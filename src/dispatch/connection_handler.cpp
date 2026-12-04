#include "dispatch/connection_handler.hpp"

#include "command/command_idempotency.hpp"
#include "upload/upload_session.hpp"

#include <nlohmann/json.hpp>

#include <cassert>
#include <string_view>
#include <utility>

namespace actuator::dispatch {
namespace {

using Json = nlohmann::json;

}  // namespace

std::optional<ConnectionHandler> ConnectionHandler::Create(
    ConnectionHandlerConfig cfg, std::shared_ptr<ConnectionHandlerDeps> deps, CreateError* out_error) {
    try {
        if (!cfg.password_auth_enabled) {
            if (!cfg.auth_user.empty() || !cfg.auth_credential.empty()) {
                if (out_error != nullptr) {
                    out_error->field = "config";
                    out_error->message = "password auth disabled but credentials provided";
                }
                if (cfg.logger != nullptr) {
                    cfg.logger->log(actuator::log::LogLevel::Warn,
                                    "event=connection_handler_create result=fail code=INVALID_AUTH_CONFIG field=config");
                }
                return std::nullopt;
            }
            auto gate = std::make_shared<actuator::auth::AuthGate>(
                actuator::auth::Authenticator::CreateDisabled(), cfg.logger);
            return ConnectionHandler(std::move(cfg), std::move(deps), std::move(gate));
        }

        auto auth = actuator::auth::Authenticator::Create(
            actuator::auth::AuthConfig{cfg.auth_user, cfg.auth_credential, cfg.max_username_bytes,
                                       cfg.max_credential_bytes});
        if (!auth.ok()) {
            if (out_error != nullptr) {
                out_error->field = auth.error.field;
                out_error->message = auth.error.message;
            }
            if (cfg.logger != nullptr) {
                cfg.logger->log(actuator::log::LogLevel::Warn,
                                "event=connection_handler_create result=fail code=INVALID_AUTH_CONFIG field=" +
                                    auth.error.field);
            }
            return std::nullopt;
        }
        auto gate = std::make_shared<actuator::auth::AuthGate>(std::move(*auth.value), cfg.logger);
        return ConnectionHandler(std::move(cfg), std::move(deps), std::move(gate));
    } catch (...) {
        if (out_error != nullptr) {
            out_error->field = "config";
            out_error->message = "invalid auth config";
        }
        if (cfg.logger != nullptr) {
            cfg.logger->log(actuator::log::LogLevel::Warn,
                            "event=connection_handler_create result=fail code=INVALID_AUTH_CONFIG field=config");
        }
        return std::nullopt;
    }
}

ConnectionHandler::ConnectionHandler(ConnectionHandlerConfig cfg, std::shared_ptr<ConnectionHandlerDeps> deps,
                                     std::shared_ptr<actuator::auth::AuthGate> gate)
    : cfg_(std::move(cfg)), deps_(std::move(deps)), gate_(std::move(gate)) {}

actuator::net::Callbacks ConnectionHandler::MakeCallbacks() {
    assert(gate_ != nullptr && "ConnectionHandler::MakeCallbacks called on invalid/moved-from handler");
    actuator::net::Callbacks cbs;
    auto gate = gate_;
    auto deps = deps_;
    auto logger = cfg_.logger;

    cbs.on_accept = [logger](actuator::net::Connection& conn) {
        auto state = std::make_shared<actuator::auth::ConnectionProtocolState>();
        auto dec = std::make_shared<actuator::protocol::FrameDecoder>();
        dec->set_audit_logger(logger, conn.id());
        state->decoder = dec;
        if (conn.mtls_authenticated()) {
            state->auth.authenticated = true;
            state->auth.auth_source = actuator::auth::AuthSource::Mtls;
            state->auth.peer_identity = conn.mtls_peer_identity();
        }
        conn.context() = state;
    };

    cbs.on_data = [gate, deps, logger](actuator::net::Connection& conn, std::span<const std::byte> data) {
        auto& state = *std::any_cast<std::shared_ptr<actuator::auth::ConnectionProtocolState>&>(conn.context());
        if (conn.mtls_authenticated() && state.auth.auth_source != actuator::auth::AuthSource::Mtls) {
            state.auth.authenticated = true;
            state.auth.auth_source = actuator::auth::AuthSource::Mtls;
            state.auth.peer_identity = conn.mtls_peer_identity();
        }
        static thread_local actuator::protocol::ProtocolCodec codec;
        codec.set_audit_logger(logger);
        actuator::protocol::FrameEncoder encoder;
        std::vector<std::vector<std::byte>> frames;
        auto st = state.decoder->push(data, frames);
        if (!st.ok()) {
            conn.close();
            return;
        }
        for (auto& body : frames) {
            auto req = codec.parse_request(std::span<const std::byte>(body.data(), body.size()), conn.id());
            actuator::protocol::Response resp;
            bool send_resp = true;
            bool close_after_send = false;
            if (!req.ok()) {
                resp = codec.make_error(req.error.request_id, req.error.code, req.error.msg, req.error.field);
            } else {
                auto gr = gate->Process(state.auth, *req.value, conn.id());
                if (gr.handled) {
                    resp = std::move(gr.response);
                    close_after_send = gr.close_after_send;
                } else if (req.value->type == "command.exec" && deps && deps->command_dispatcher != nullptr) {
                    if (!state.commands) {
                        state.commands = std::make_shared<actuator::command::ConnectionCommandState>();
                    }
                    auto dr = deps->command_dispatcher->Dispatch(*req.value, conn.id(), conn.fd(), state.commands);
                    if (dr.async_started) {
                        send_resp = false;
                    } else if (dr.has_immediate) {
                        resp = std::move(dr.immediate_response);
                    } else {
                        resp = codec.make_ok(req.value->id, Json::object());
                    }
                } else if (req.value->type == "file.upload" && deps && deps->upload_dispatcher != nullptr) {
                    if (!state.uploads) {
                        state.uploads = std::make_shared<actuator::upload::ConnectionUploadState>();
                    }
                    auto ur = deps->upload_dispatcher->Dispatch(*req.value, conn.id(), conn.fd(), state.uploads);
                    if (ur.async_started) {
                        send_resp = false;
                    } else if (ur.has_immediate) {
                        resp = std::move(ur.immediate_response);
                    } else {
                        resp = codec.make_ok(req.value->id, Json::object());
                    }
                } else {
                    resp = codec.make_ok(req.value->id, Json::object());
                }
            }
            if (!send_resp) {
                continue;
            }
            auto bytes = codec.serialize_response(resp);
            if (!bytes.ok() || !bytes.value.has_value()) {
                conn.close();
                return;
            }
            auto [est, out] =
                encoder.encode(std::span<const std::byte>(bytes.value->data(), bytes.value->size()));
            if (!est.ok()) {
                conn.close();
                return;
            }
            (void)conn.send(std::span<const std::byte>(out.data(), out.size()));
            if (close_after_send) {
                // best-effort delivery then fail-closed; remaining decoded frames in this batch are dropped.
                conn.close("auth_failure_limit");
                return;
            }
        }
    };

    cbs.on_close = [deps](actuator::net::Connection& conn, std::string_view) {
        try {
            auto& state = *std::any_cast<std::shared_ptr<actuator::auth::ConnectionProtocolState>&>(conn.context());
            if (deps && deps->upload_dispatcher && state.uploads) {
                deps->upload_dispatcher->AbortConnectionUploads(*state.uploads, conn.id());
            }
        } catch (...) {
        }
        conn.context().reset();
    };
    return cbs;
}

}  // namespace actuator::dispatch