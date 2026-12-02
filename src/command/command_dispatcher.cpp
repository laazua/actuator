#include "command/command_dispatcher.hpp"

#include "protocol/frame_codec.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <exception>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace actuator::command {
namespace {

using Json = nlohmann::json;
using actuator::protocol::ProtocolErrorCode;
using actuator::protocol::Response;

[[nodiscard]] bool HasControlChars(std::string_view s) noexcept {
    for (unsigned char c : s) {
        if (c <= 0x1Fu || c == 0x7Fu) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] bool HasNul(std::string_view s) noexcept {
    return s.find('\0') != std::string_view::npos;
}

[[nodiscard]] bool IsValidStringField(const std::string& s, size_t max_bytes) noexcept {
    return !s.empty() && s.size() <= max_bytes && !HasControlChars(s) && !HasNul(s);
}

void Log(actuator::log::Logger* logger, actuator::log::LogLevel level, const std::string& msg) {
    if (logger != nullptr) {
        logger->log(level, msg);
    }
}

[[nodiscard]] std::string SafeId(const std::string& id) {
    return id.empty() ? "<empty>" : id;
}

[[nodiscard]] std::string SafeCommand(const std::string& cmd) {
    if (cmd.size() <= 256) return cmd;
    return cmd.substr(0, 256) + "<trunc>";
}

[[nodiscard]] Response MakeErrorResp(std::string_view id, ProtocolErrorCode code,
                                     std::string_view msg = {}, std::string_view field = {},
                                     std::string_view reason = {}) {
    Response resp;
    resp.v = actuator::protocol::kProtocolVersion;
    resp.id = std::string(id);
    resp.ok = false;
    resp.code = code;
    resp.msg = msg.empty() ? std::string(actuator::protocol::ErrorCodeMessage(code)) : std::string(msg);
    resp.data = Json::object();
    Json err = Json::object();
    if (!field.empty()) {
        err["field"] = std::string(field);
    }
    if (!reason.empty()) {
        err["reason"] = std::string(reason);
    }
    resp.error = std::move(err);
    return resp;
}

[[nodiscard]] Json ResultMetaJson(const CommandResult& r) {
    Json j = Json::object();
    j["exit_code"] = r.exit_code;
    j["stdout"] = r.stdout_text;
    j["stderr"] = r.stderr_text;
    j["timed_out"] = r.timed_out;
    j["truncated"] = r.truncated;
    j["duration_ms"] = r.duration_ms;
    if (r.idempotency_key.has_value()) {
        j["idempotency_key"] = *r.idempotency_key;
    } else {
        j["idempotency_key"] = nullptr;
    }
    return j;
}

[[nodiscard]] Response ResultToResponse(const CommandResult& r) {
    if (r.code == ProtocolErrorCode::Timeout) {
        Response resp;
        resp.v = actuator::protocol::kProtocolVersion;
        resp.id = r.request_id;
        resp.ok = false;
        resp.code = ProtocolErrorCode::Timeout;
        resp.msg = std::string(actuator::protocol::ErrorCodeMessage(ProtocolErrorCode::Timeout));
        resp.data = Json::object();
        resp.error = ResultMetaJson(r);
        return resp;
    }
    if (r.ok && r.code == ProtocolErrorCode::Ok) {
        Response resp;
        resp.v = actuator::protocol::kProtocolVersion;
        resp.id = r.request_id;
        resp.ok = true;
        resp.code = ProtocolErrorCode::Ok;
        resp.msg = std::string(actuator::protocol::ErrorCodeMessage(ProtocolErrorCode::Ok));
        resp.data = ResultMetaJson(r);
        resp.error = std::nullopt;
        return resp;
    }
    Response resp;
    resp.v = actuator::protocol::kProtocolVersion;
    resp.id = r.request_id;
    resp.ok = false;
    resp.code = r.code;
    resp.msg = std::string(actuator::protocol::ErrorCodeMessage(r.code));
    resp.data = Json::object();
    resp.error = ResultMetaJson(r);
    return resp;
}

[[nodiscard]] Response ResponseWithRequestId(Response resp, std::string_view request_id) {
    resp.id = std::string(request_id);
    return resp;
}

[[nodiscard]] bool CommandAllowed(const CommandExecConfig& cfg, const std::string& command) {
    if (cfg.allowed_commands.empty()) return true;
    return std::find(cfg.allowed_commands.begin(), cfg.allowed_commands.end(), command) !=
           cfg.allowed_commands.end();
}

}  // namespace

CommandDispatcher::CommandDispatcher(actuator::net::TcpServer& server,
                                     CommandExecutor& executor,
                                     const actuator::protocol::ProtocolCodec& codec,
                                     CommandExecConfig cfg,
                                     actuator::log::Logger* logger)
    : server_(server), executor_(executor), codec_(codec), cfg_(std::move(cfg)), logger_(logger) {
    if (const auto err = ValidateCommandExecConfig(cfg_); err.has_value()) {
        // fail-fast: config invalid; keep dispatcher unusable by forcing restrictive state? 
        // Throwing is acceptable during construction; alternatively clamp? Design says reject, no clamp.
        throw std::invalid_argument("invalid CommandExecConfig: " + err->field);
    }
}

CommandDispatchResult CommandDispatcher::Dispatch(const actuator::protocol::Request& req,
                                                  uint64_t conn_id,
                                                  int conn_fd,
                                                  std::shared_ptr<ConnectionCommandState> cmd_state) {
    CommandDispatchResult out;
    if (req.type != "command.exec") {
        return out;
    }

    const std::string req_id = req.id;
    const auto& payload = req.payload;
    if (!payload.is_object()) {
        Log(logger_, actuator::log::LogLevel::Warn,
            "event=command_exec_reject conn_id=" + std::to_string(conn_id) +
                " request_id=" + SafeId(req_id) + " code=INVALID_REQUEST field=payload");
        out.has_immediate = true;
        out.immediate_response = MakeErrorResp(req_id, ProtocolErrorCode::InvalidRequest, {}, "payload");
        return out;
    }

    // Unknown fields rejected
    for (auto it = payload.begin(); it != payload.end(); ++it) {
        const std::string& k = it.key();
        if (k != "command" && k != "args" && k != "timeout_ms" && k != "idempotency_key") {
            Log(logger_, actuator::log::LogLevel::Warn,
                "event=command_exec_reject conn_id=" + std::to_string(conn_id) +
                    " request_id=" + SafeId(req_id) + " code=INVALID_REQUEST field=payload." + k);
            out.has_immediate = true;
            out.immediate_response = MakeErrorResp(req_id, ProtocolErrorCode::InvalidRequest, {},
                                                   "payload." + k);
            return out;
        }
    }

    // command (required)
    auto cmd_it = payload.find("command");
    if (cmd_it == payload.end() || !cmd_it->is_string()) {
        Log(logger_, actuator::log::LogLevel::Warn,
            "event=command_exec_reject conn_id=" + std::to_string(conn_id) +
                " request_id=" + SafeId(req_id) + " code=INVALID_REQUEST field=payload.command");
        out.has_immediate = true;
        out.immediate_response = MakeErrorResp(req_id, ProtocolErrorCode::InvalidRequest, {}, "payload.command");
        return out;
    }
    const std::string command = cmd_it->get<std::string>();
    if (!IsValidStringField(command, cfg_.max_command_bytes)) {
        Log(logger_, actuator::log::LogLevel::Warn,
            "event=command_exec_reject conn_id=" + std::to_string(conn_id) +
                " request_id=" + SafeId(req_id) + " code=INVALID_REQUEST field=payload.command");
        out.has_immediate = true;
        out.immediate_response = MakeErrorResp(req_id, ProtocolErrorCode::InvalidRequest, {}, "payload.command");
        return out;
    }

    // args (optional)
    std::vector<std::string> args;
    auto args_it = payload.find("args");
    if (args_it != payload.end()) {
        if (!args_it->is_array()) {
            Log(logger_, actuator::log::LogLevel::Warn,
                "event=command_exec_reject conn_id=" + std::to_string(conn_id) +
                    " request_id=" + SafeId(req_id) + " code=INVALID_REQUEST field=payload.args");
            out.has_immediate = true;
            out.immediate_response = MakeErrorResp(req_id, ProtocolErrorCode::InvalidRequest, {}, "payload.args");
            return out;
        }
        if (args_it->size() > cfg_.max_args) {
            Log(logger_, actuator::log::LogLevel::Warn,
                "event=command_exec_reject conn_id=" + std::to_string(conn_id) +
                    " request_id=" + SafeId(req_id) + " code=INVALID_REQUEST field=payload.args");
            out.has_immediate = true;
            out.immediate_response = MakeErrorResp(req_id, ProtocolErrorCode::InvalidRequest, {}, "payload.args");
            return out;
        }
        args.reserve(args_it->size());
        for (size_t i = 0; i < args_it->size(); ++i) {
            const auto& el = (*args_it)[i];
            if (!el.is_string()) {
                Log(logger_, actuator::log::LogLevel::Warn,
                    "event=command_exec_reject conn_id=" + std::to_string(conn_id) +
                        " request_id=" + SafeId(req_id) + " code=INVALID_REQUEST field=payload.args[" +
                        std::to_string(i) + "]");
                out.has_immediate = true;
                out.immediate_response = MakeErrorResp(req_id, ProtocolErrorCode::InvalidRequest, {},
                                                       "payload.args[" + std::to_string(i) + "]");
                return out;
            }
            std::string arg = el.get<std::string>();
            if (!IsValidStringField(arg, cfg_.max_arg_bytes)) {
                Log(logger_, actuator::log::LogLevel::Warn,
                    "event=command_exec_reject conn_id=" + std::to_string(conn_id) +
                        " request_id=" + SafeId(req_id) + " code=INVALID_REQUEST field=payload.args[" +
                        std::to_string(i) + "]");
                out.has_immediate = true;
                out.immediate_response = MakeErrorResp(req_id, ProtocolErrorCode::InvalidRequest, {},
                                                       "payload.args[" + std::to_string(i) + "]");
                return out;
            }
            args.push_back(std::move(arg));
        }
    }

    // timeout_ms (optional)
    uint32_t timeout_ms = cfg_.default_timeout_ms;
    auto to_it = payload.find("timeout_ms");
    if (to_it != payload.end()) {
        if (!to_it->is_number_integer() || to_it->is_boolean()) {
            Log(logger_, actuator::log::LogLevel::Warn,
                "event=command_exec_reject conn_id=" + std::to_string(conn_id) +
                    " request_id=" + SafeId(req_id) + " code=INVALID_REQUEST field=payload.timeout_ms");
            out.has_immediate = true;
            out.immediate_response =
                MakeErrorResp(req_id, ProtocolErrorCode::InvalidRequest, {}, "payload.timeout_ms");
            return out;
        }
        if (to_it->is_number_unsigned()) {
            const auto v = to_it->get<uint64_t>();
            if (v < 1 || v > cfg_.max_timeout_ms) {
                Log(logger_, actuator::log::LogLevel::Warn,
                    "event=command_exec_reject conn_id=" + std::to_string(conn_id) +
                        " request_id=" + SafeId(req_id) + " code=INVALID_REQUEST field=payload.timeout_ms");
                out.has_immediate = true;
                out.immediate_response =
                    MakeErrorResp(req_id, ProtocolErrorCode::InvalidRequest, {}, "payload.timeout_ms");
                return out;
            }
            timeout_ms = static_cast<uint32_t>(v);
        } else {
            const auto v = to_it->get<int64_t>();
            if (v < 1 || static_cast<uint64_t>(v) > cfg_.max_timeout_ms) {
                Log(logger_, actuator::log::LogLevel::Warn,
                    "event=command_exec_reject conn_id=" + std::to_string(conn_id) +
                        " request_id=" + SafeId(req_id) + " code=INVALID_REQUEST field=payload.timeout_ms");
                out.has_immediate = true;
                out.immediate_response =
                    MakeErrorResp(req_id, ProtocolErrorCode::InvalidRequest, {}, "payload.timeout_ms");
                return out;
            }
            timeout_ms = static_cast<uint32_t>(v);
        }
    }

    // idempotency_key (optional)
    std::optional<std::string> idempotency_key;
    bool idempotency_key_present = false;
    auto ik_it = payload.find("idempotency_key");
    if (ik_it != payload.end()) {
        idempotency_key_present = true;
        if (!ik_it->is_string()) {
            Log(logger_, actuator::log::LogLevel::Warn,
                "event=command_exec_reject conn_id=" + std::to_string(conn_id) +
                    " request_id=" + SafeId(req_id) + " code=INVALID_REQUEST field=payload.idempotency_key");
            out.has_immediate = true;
            out.immediate_response =
                MakeErrorResp(req_id, ProtocolErrorCode::InvalidRequest, {}, "payload.idempotency_key");
            return out;
        }
        std::string key = ik_it->get<std::string>();
        if (!IsValidStringField(key, cfg_.max_idempotency_key_bytes)) {
            Log(logger_, actuator::log::LogLevel::Warn,
                "event=command_exec_reject conn_id=" + std::to_string(conn_id) +
                    " request_id=" + SafeId(req_id) + " code=INVALID_REQUEST field=payload.idempotency_key");
            out.has_immediate = true;
            out.immediate_response =
                MakeErrorResp(req_id, ProtocolErrorCode::InvalidRequest, {}, "payload.idempotency_key");
            return out;
        }
        idempotency_key = std::move(key);
    }

    // F-008 policy check (after payload validation, before dedup/execution)
    if (!CommandAllowed(cfg_, command)) {
        Log(logger_, actuator::log::LogLevel::Warn,
            "event=command_exec_policy_reject conn_id=" + std::to_string(conn_id) +
                " request_id=" + SafeId(req_id) + " code=FORBIDDEN reason=command_not_allowed " +
                "idempotency_key_present=" + (idempotency_key_present ? "true" : "false"));
        out.has_immediate = true;
        out.immediate_response = MakeErrorResp(req_id, ProtocolErrorCode::Forbidden, "forbidden",
                                               "payload.command", "command_not_allowed");
        return out;
    }

    // F-008 dedup lookup (poll-thread only)
    CommandFingerprint fp{};
    bool dedup_enabled = idempotency_key_present && cmd_state != nullptr;
    if (dedup_enabled) {
        fp = ComputeCommandFingerprint(command, args, timeout_ms);
        auto it = cmd_state->entries.find(*idempotency_key);
        if (it != cmd_state->entries.end() && it->second) {
            const auto& entry = *it->second;
            if (entry.state == CommandIdempotencyState::Completed) {
                if (FingerprintEqual(entry.fingerprint, fp)) {
                    TouchCompletedLru(*cmd_state, *idempotency_key);
                    Log(logger_, actuator::log::LogLevel::Info,
                        "event=command_exec_dedup_hit conn_id=" + std::to_string(conn_id) +
                            " request_id=" + SafeId(req_id) +
                            " code=" + std::string(actuator::protocol::ErrorCodeString(entry.completed_result.code)) +
                            " idempotency_key_present=true");
                    out.has_immediate = true;
                    out.immediate_response = ResponseWithRequestId(ResultToResponse(entry.completed_result), req_id);
                    return out;
                }
                Log(logger_, actuator::log::LogLevel::Warn,
                    "event=command_exec_conflict conn_id=" + std::to_string(conn_id) +
                        " request_id=" + SafeId(req_id) +
                        " code=CONFLICT reason=idempotency_conflict idempotency_key_present=true");
                out.has_immediate = true;
                out.immediate_response = MakeErrorResp(req_id, ProtocolErrorCode::Conflict, "conflict", {},
                                                       "idempotency_conflict");
                return out;
            }
            if (entry.state == CommandIdempotencyState::InFlight) {
                if (FingerprintEqual(entry.fingerprint, fp)) {
                    Log(logger_, actuator::log::LogLevel::Warn,
                        "event=command_exec_inflight conn_id=" + std::to_string(conn_id) +
                            " request_id=" + SafeId(req_id) +
                            " code=BUSY reason=idempotency_inflight idempotency_key_present=true");
                    out.has_immediate = true;
                    out.immediate_response = MakeErrorResp(req_id, ProtocolErrorCode::Busy, "server busy", {},
                                                           "idempotency_inflight");
                    return out;
                }
                Log(logger_, actuator::log::LogLevel::Warn,
                    "event=command_exec_conflict conn_id=" + std::to_string(conn_id) +
                        " request_id=" + SafeId(req_id) +
                        " code=CONFLICT reason=idempotency_conflict idempotency_key_present=true");
                out.has_immediate = true;
                out.immediate_response = MakeErrorResp(req_id, ProtocolErrorCode::Conflict, "conflict", {},
                                                       "idempotency_conflict");
                return out;
            }
        }

        // miss: ensure capacity for one new InFlight
        const size_t max_entries = cfg_.max_idempotency_entries_per_conn;
        if (cmd_state->entries.size() >= max_entries) {
            TrimCompletedLru(*cmd_state, max_entries > 0 ? max_entries - 1 : 0);
        }
        if (cmd_state->entries.size() >= max_entries) {
            Log(logger_, actuator::log::LogLevel::Warn,
                "event=command_exec_dedup_reject conn_id=" + std::to_string(conn_id) +
                    " request_id=" + SafeId(req_id) +
                    " code=BUSY reason=idempotency_cache_full idempotency_key_present=true");
            out.has_immediate = true;
            out.immediate_response = MakeErrorResp(req_id, ProtocolErrorCode::Busy, "server busy", {},
                                                   "idempotency_cache_full");
            return out;
        }

        auto entry = std::make_shared<CommandIdempotencyEntry>();
        entry->key = *idempotency_key;
        entry->fingerprint = fp;
        entry->state = CommandIdempotencyState::InFlight;
        cmd_state->entries.emplace(*idempotency_key, entry);
        ++cmd_state->inflight_count;
    }

    CommandRequest creq;
    creq.command = command;
    creq.args = args;
    creq.timeout_ms = timeout_ms;
    creq.idempotency_key = idempotency_key;
    creq.request_id = req_id;
    creq.conn_id = conn_id;

    Log(logger_, actuator::log::LogLevel::Info,
        "event=command_exec_accept conn_id=" + std::to_string(conn_id) +
            " request_id=" + SafeId(req_id) + " command=" + SafeCommand(command) +
            " argc=" + std::to_string(creq.args.size()) +
            " timeout_ms=" + std::to_string(timeout_ms) +
            " idempotency_key_present=" + (idempotency_key_present ? "true" : "false"));

    const std::string safe_cmd = SafeCommand(command);
    const std::string dedup_key = idempotency_key_present ? *idempotency_key : std::string{};
    const CommandFingerprint dedup_fp = fp;
    const size_t max_entries = cfg_.max_idempotency_entries_per_conn;

    const auto submitted = executor_.submit(
        std::move(creq),
        [this, conn_fd, safe_cmd, cmd_state, dedup_key, dedup_fp, max_entries](CommandResult result) {
            if (result.timed_out) {
                Log(logger_, actuator::log::LogLevel::Warn,
                    "event=command_exec_timeout conn_id=" + std::to_string(result.conn_id) +
                        " request_id=" + SafeId(result.request_id) + " command=" + safe_cmd +
                        " duration_ms=" + std::to_string(result.duration_ms));
            }
            Log(logger_, actuator::log::LogLevel::Info,
                "event=command_exec_done conn_id=" + std::to_string(result.conn_id) +
                    " request_id=" + SafeId(result.request_id) + " command=" + safe_cmd +
                    " exit_code=" + std::to_string(result.exit_code) +
                    " timed_out=" + (result.timed_out ? "true" : "false") +
                    " truncated=" + (result.truncated ? "true" : "false") +
                    " duration_ms=" + std::to_string(result.duration_ms) +
                    " code=" + std::string(actuator::protocol::ErrorCodeString(result.code)));

            const std::string req_id_str = result.request_id;
            const uint64_t cid = result.conn_id;
            const ProtocolErrorCode code = result.code;
            const bool posted = server_.post(
                [this, conn_fd, cmd_state, dedup_key, dedup_fp, max_entries, result = std::move(result),
                 req_id_str, cid, code]() mutable {
                    // Poll-thread only: converge idempotency state before send/discard.
                    if (cmd_state && !dedup_key.empty()) {
                        CompleteEntry(*cmd_state, dedup_key, dedup_fp, result, max_entries);
                    }

                    auto* conn = server_.find_connection(conn_fd);
                    if (conn == nullptr || conn->closed()) {
                        Log(logger_, actuator::log::LogLevel::Debug,
                            "event=command_exec_drop conn_id=" + std::to_string(cid) +
                                " request_id=" + SafeId(req_id_str) + " reason=conn_gone code=" +
                                std::string(actuator::protocol::ErrorCodeString(code)));
                        return;
                    }
                    Response resp = ResultToResponse(result);
                    auto bytes = codec_.serialize_response(resp);
                    if (!bytes.ok() || !bytes.value.has_value()) {
                        Log(logger_, actuator::log::LogLevel::Error,
                            "event=command_exec_error conn_id=" + std::to_string(cid) +
                                " request_id=" + SafeId(req_id_str) + " stage=serialize code=INTERNAL_ERROR");
                        auto fallback = codec_.encode_error_response(req_id_str, ProtocolErrorCode::InternalError);
                        actuator::protocol::FrameEncoder enc;
                        auto [st, frame] = enc.encode(std::span<const std::byte>(fallback.data(), fallback.size()));
                        if (st.ok()) {
                            (void)conn->send(std::span<const std::byte>(frame.data(), frame.size()));
                        }
                        return;
                    }
                    actuator::protocol::FrameEncoder enc;
                    auto [st, frame] =
                        enc.encode(std::span<const std::byte>(bytes.value->data(), bytes.value->size()));
                    if (!st.ok()) {
                        Log(logger_, actuator::log::LogLevel::Error,
                            "event=command_exec_error conn_id=" + std::to_string(cid) +
                                " request_id=" + SafeId(req_id_str) + " stage=encode code=INTERNAL_ERROR");
                        return;
                    }
                    (void)conn->send(std::span<const std::byte>(frame.data(), frame.size()));
                });

            if (!posted) {
                Log(logger_, actuator::log::LogLevel::Warn,
                    "event=command_exec_drop conn_id=" + std::to_string(result.conn_id) +
                        " request_id=" + SafeId(result.request_id) + " reason=post_rejected code=" +
                        std::string(actuator::protocol::ErrorCodeString(code)));
                // F-008: no state mutation on worker thread; InFlight retained until connection close.
            }
        });

    if (!submitted) {
        if (dedup_enabled && cmd_state) {
            auto it = cmd_state->entries.find(*idempotency_key);
            if (it != cmd_state->entries.end() && it->second &&
                it->second->state == CommandIdempotencyState::InFlight &&
                FingerprintEqual(it->second->fingerprint, fp)) {
                RemoveEntry(*cmd_state, *idempotency_key);
            }
        }
        Log(logger_, actuator::log::LogLevel::Warn,
            "event=command_exec_busy conn_id=" + std::to_string(conn_id) +
                " request_id=" + SafeId(req_id));
        out.has_immediate = true;
        out.immediate_response = MakeErrorResp(req_id, ProtocolErrorCode::Busy);
        return out;
    }

    out.async_started = true;
    return out;
}

}  // namespace actuator::command