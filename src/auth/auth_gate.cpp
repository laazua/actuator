#include "auth/auth_gate.hpp"

#include "auth/auth_config.hpp"

#include <nlohmann/json.hpp>

#include <exception>
#include <string>
#include <string_view>

namespace actuator::auth {
namespace {

using Json = nlohmann::json;

[[nodiscard]] std::string SafeId(const std::string& id) {
    return id.empty() ? "<empty>" : id;
}

[[nodiscard]] std::string SafeType(const std::string& type) {
    return type.empty() ? "<empty>" : type;
}

void Log(log::Logger* logger, log::LogLevel level, const std::string& msg) {
    if (logger != nullptr) {
        logger->log(level, msg);
    }
}

[[nodiscard]] bool IsValidAuthField(const Json& payload, const char* key, size_t max_bytes,
                                    std::string_view& out_value) {
    auto it = payload.find(key);
    if (it == payload.end() || !it->is_string()) {
        return false;
    }
    const auto& s = it->get_ref<const std::string&>();
    if (s.empty() || s.size() > max_bytes || HasControlChars(s)) {
        return false;
    }
    out_value = s;
    return true;
}

[[nodiscard]] protocol::Response MakeUnauthorized(std::string_view id) {
    protocol::Response resp;
    resp.v = protocol::kProtocolVersion;
    resp.id = std::string(id);
    resp.ok = false;
    resp.code = protocol::ProtocolErrorCode::Unauthorized;
    resp.msg = std::string(protocol::ErrorCodeMessage(protocol::ProtocolErrorCode::Unauthorized));
    resp.data = Json::object();
    resp.error = Json::object();
    return resp;
}

[[nodiscard]] protocol::Response MakeInvalidRequest(std::string_view id, std::string_view field) {
    protocol::Response resp;
    resp.v = protocol::kProtocolVersion;
    resp.id = std::string(id);
    resp.ok = false;
    resp.code = protocol::ProtocolErrorCode::InvalidRequest;
    resp.msg = std::string(protocol::ErrorCodeMessage(protocol::ProtocolErrorCode::InvalidRequest));
    resp.data = Json::object();
    Json err = Json::object();
    err["field"] = std::string(field);
    resp.error = std::move(err);
    return resp;
}

[[nodiscard]] protocol::Response MakeOk(std::string_view id) {
    protocol::Response resp;
    resp.v = protocol::kProtocolVersion;
    resp.id = std::string(id);
    resp.ok = true;
    resp.code = protocol::ProtocolErrorCode::Ok;
    resp.msg = std::string(protocol::ErrorCodeMessage(protocol::ProtocolErrorCode::Ok));
    resp.data = Json::object();
    resp.data["authenticated"] = true;
    resp.error = std::nullopt;
    return resp;
}

[[nodiscard]] protocol::Response MakeForbidden(std::string_view id, std::string_view msg) {
    protocol::Response resp;
    resp.v = protocol::kProtocolVersion;
    resp.id = std::string(id);
    resp.ok = false;
    resp.code = protocol::ProtocolErrorCode::Forbidden;
    resp.msg = std::string(msg);
    resp.data = Json::object();
    resp.error = Json::object();
    return resp;
}

[[nodiscard]] protocol::Response MakeInternalError(std::string_view id) {
    protocol::Response resp;
    resp.v = protocol::kProtocolVersion;
    resp.id = std::string(id);
    resp.ok = false;
    resp.code = protocol::ProtocolErrorCode::InternalError;
    resp.msg = std::string(protocol::ErrorCodeMessage(protocol::ProtocolErrorCode::InternalError));
    resp.data = Json::object();
    resp.error = Json::object();
    return resp;
}

}  // namespace

AuthGate::AuthGate(Authenticator authenticator, log::Logger* logger)
    : authenticator_(std::move(authenticator)), logger_(logger) {}

bool AuthGate::IsAuthRequest(const protocol::Request& request) noexcept {
    return request.type == "auth.login";
}

GateResult AuthGate::Process(ConnectionAuthState& state, const protocol::Request& request,
                             uint64_t conn_id) const {
    try {
        const std::string req_id = request.id;
        const std::string req_type = request.type;

        if (IsAuthRequest(request)) {
            if (!authenticator_.password_auth_enabled()) {
                Log(logger_, log::LogLevel::Warn,
                    "event=auth_login conn_id=" + std::to_string(conn_id) + " request_id=" + SafeId(req_id) +
                        " type=auth.login result=reject code=FORBIDDEN reason=password_auth_disabled");
                return GateResult{true, MakeForbidden(req_id, "password authentication disabled"), false};
            }

            const auto& cfg = authenticator_.config();
            if (!request.payload.is_object()) {
                Log(logger_, log::LogLevel::Warn,
                    "event=auth_login conn_id=" + std::to_string(conn_id) + " request_id=" + SafeId(req_id) +
                        " type=auth.login result=fail code=INVALID_REQUEST field=payload");
                return GateResult{true, MakeInvalidRequest(req_id, "payload")};
            }

            std::string_view username;
            std::string_view credential;
            const bool has_username = request.payload.find("username") != request.payload.end();
            const bool has_credential = request.payload.find("credential") != request.payload.end();

            if (!has_username || !IsValidAuthField(request.payload, "username", cfg.max_username_bytes, username)) {
                Log(logger_, log::LogLevel::Warn,
                    "event=auth_login conn_id=" + std::to_string(conn_id) + " request_id=" + SafeId(req_id) +
                        " type=auth.login result=fail code=INVALID_REQUEST field=payload.username");
                return GateResult{true, MakeInvalidRequest(req_id, "payload.username")};
            }
            if (!has_credential ||
                !IsValidAuthField(request.payload, "credential", cfg.max_credential_bytes, credential)) {
                Log(logger_, log::LogLevel::Warn,
                    "event=auth_login conn_id=" + std::to_string(conn_id) + " request_id=" + SafeId(req_id) +
                        " type=auth.login result=fail code=INVALID_REQUEST field=payload.credential");
                return GateResult{true, MakeInvalidRequest(req_id, "payload.credential")};
            }

            const bool verified = authenticator_.Verify(username, credential);
            const char* auth_source = "none";
            if (state.auth_source == AuthSource::Mtls) {
                auth_source = "mtls";
            } else if (state.auth_source == AuthSource::Password) {
                auth_source = "password";
            }

            if (verified) {
                if (state.auth_source != AuthSource::Mtls) {
                    state.authenticated = true;
                    state.auth_source = AuthSource::Password;
                    state.auth_failures = 0;
                    state.peer_identity.clear();
                }
                Log(logger_, log::LogLevel::Info,
                    "event=auth_login conn_id=" + std::to_string(conn_id) + " request_id=" + SafeId(req_id) +
                        " type=auth.login result=ok code=OK auth_source=" + auth_source);
                return GateResult{true, MakeOk(req_id)};
            }

            // Invalid credentials: do not downgrade existing authenticated state, and do not
            // count attempts on an already trusted connection.
            if (state.authenticated) {
                Log(logger_, log::LogLevel::Warn,
                    "event=auth_login conn_id=" + std::to_string(conn_id) + " request_id=" + SafeId(req_id) +
                        " type=auth.login result=fail code=UNAUTHORIZED auth_source=" + auth_source);
                return GateResult{true, MakeUnauthorized(req_id)};
            }

            // Count only verification failures; malformed requests returned above are not counted.
            // Build response and log text first, commit the counter last: if anything throws, the
            // attempt is not consumed and the outer catch maps it to INTERNAL_ERROR.
            const std::uint32_t fails = state.auth_failures + 1;
            const bool lockout = fails >= kMaxAuthFailures;
            auto unauthorized = MakeUnauthorized(req_id);
            const std::string fails_text = std::to_string(fails);
            Log(logger_, log::LogLevel::Warn,
                "event=auth_login conn_id=" + std::to_string(conn_id) + " request_id=" + SafeId(req_id) +
                    " type=auth.login result=fail code=UNAUTHORIZED fails=" + fails_text);
            if (lockout) {
                Log(logger_, log::LogLevel::Warn,
                    "event=auth_lockout conn_id=" + std::to_string(conn_id) + " request_id=" + SafeId(req_id) +
                        " type=auth.login result=fail code=UNAUTHORIZED reason=auth_failure_limit fails=" +
                        fails_text);
            }
            state.auth_failures = fails;
            return GateResult{true, std::move(unauthorized), lockout};
        }

        if (!state.authenticated) {
            Log(logger_, log::LogLevel::Warn,
                "event=auth_reject conn_id=" + std::to_string(conn_id) + " request_id=" + SafeId(req_id) +
                    " type=" + SafeType(req_type) + " result=reject code=UNAUTHORIZED");
            return GateResult{true, MakeUnauthorized(req_id)};
        }

        return GateResult{false, protocol::Response{}};
    } catch (...) {
        Log(logger_, log::LogLevel::Error,
            "event=auth_error conn_id=" + std::to_string(conn_id) +
                " request_id=<unknown> type=auth.login result=error code=INTERNAL_ERROR");
        return GateResult{true, MakeInternalError("")};
    }
}

}  // namespace actuator::auth