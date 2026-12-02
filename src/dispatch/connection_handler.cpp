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

ConnectionHandler::ConnectionHandler(ConnectionHandlerConfig cfg, std::shared_ptr<ConnectionHandlerDeps> deps)
    : cfg_(std::move(cfg)), deps_(std::move(deps)) {
    auto auth = actuator::auth::Authenticator::Create(
        actuator::auth::AuthConfig{cfg_.auth_user, cfg_.auth_credential, cfg_.max_username_bytes,
                                   cfg_.max_credential_bytes});
    if (!auth.ok()) {
        return;
    }
    gate_ = std::make_shared<actuator::auth::AuthGate>(std::move(*auth.value), cfg_.logger);
}

actuator::net::Callbacks ConnectionHandler::MakeCallbacks() {
    actuator::net::Callbacks cbs;
    auto gate = gate_;
    auto deps = deps_;
    auto logger = cfg_.logger;

    cbs.on_accept = [logger](actuator::net::Connection& conn) {
        auto state = std::make_shared<actuator::auth::ConnectionProtocolState>();
        auto dec = std::make_shared<actuator::protocol::FrameDecoder>();
        dec->set_audit_logger(logger, conn.id());
        state->decoder = dec;
        conn.context() = state;
    };

    cbs.on_data = [gate, deps, logger](actuator::net::Connection& conn, std::span<const std::byte> data) {
        auto& state = *std::any_cast<std::shared_ptr<actuator::auth::ConnectionProtocolState>&>(conn.context());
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
            if (!req.ok()) {
                resp = codec.make_error(req.error.request_id, req.error.code, req.error.msg, req.error.field);
            } else {
                auto gr = gate->Process(state.auth, *req.value, conn.id());
                if (gr.handled) {
                    resp = std::move(gr.response);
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