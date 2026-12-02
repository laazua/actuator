#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace actuator::protocol {

enum class ProtocolErrorCode : uint16_t {
    Ok = 0,
    InvalidJson = 1001,
    InvalidRequest = 1002,
    UnsupportedVersion = 1003,
    UnknownType = 1004,
    LimitExceeded = 1005,
    Unauthorized = 1006,
    Forbidden = 1007,
    NotFound = 1008,
    Conflict = 1009,
    Timeout = 1010,
    ExecFailed = 1011,
    Busy = 1012,
    InternalError = 1500,
};

[[nodiscard]] inline std::string_view ErrorCodeString(ProtocolErrorCode code) noexcept {
    switch (code) {
        case ProtocolErrorCode::Ok: return "OK";
        case ProtocolErrorCode::InvalidJson: return "INVALID_JSON";
        case ProtocolErrorCode::InvalidRequest: return "INVALID_REQUEST";
        case ProtocolErrorCode::UnsupportedVersion: return "UNSUPPORTED_VERSION";
        case ProtocolErrorCode::UnknownType: return "UNKNOWN_TYPE";
        case ProtocolErrorCode::LimitExceeded: return "LIMIT_EXCEEDED";
        case ProtocolErrorCode::Unauthorized: return "UNAUTHORIZED";
        case ProtocolErrorCode::Forbidden: return "FORBIDDEN";
        case ProtocolErrorCode::NotFound: return "NOT_FOUND";
        case ProtocolErrorCode::Conflict: return "CONFLICT";
        case ProtocolErrorCode::Timeout: return "TIMEOUT";
        case ProtocolErrorCode::ExecFailed: return "EXEC_FAILED";
        case ProtocolErrorCode::Busy: return "BUSY";
        case ProtocolErrorCode::InternalError: return "INTERNAL_ERROR";
    }
    return "INTERNAL_ERROR";
}

[[nodiscard]] inline std::string_view ErrorCodeMessage(ProtocolErrorCode code) noexcept {
    switch (code) {
        case ProtocolErrorCode::Ok: return "ok";
        case ProtocolErrorCode::InvalidJson: return "invalid json";
        case ProtocolErrorCode::InvalidRequest: return "invalid request";
        case ProtocolErrorCode::UnsupportedVersion: return "unsupported version";
        case ProtocolErrorCode::UnknownType: return "unknown type";
        case ProtocolErrorCode::LimitExceeded: return "limit exceeded";
        case ProtocolErrorCode::Unauthorized: return "unauthorized";
        case ProtocolErrorCode::Forbidden: return "forbidden";
        case ProtocolErrorCode::NotFound: return "not found";
        case ProtocolErrorCode::Conflict: return "conflict";
        case ProtocolErrorCode::Timeout: return "command execution timeout";
        case ProtocolErrorCode::ExecFailed: return "command execution failed";
        case ProtocolErrorCode::Busy: return "server busy";
        case ProtocolErrorCode::InternalError: return "internal error";
    }
    return "internal error";
}

struct ProtocolError {
    ProtocolErrorCode code = ProtocolErrorCode::InvalidRequest;
    std::string msg;
    std::string field;       // optional, non-sensitive metadata
    std::string request_id;  // best-effort extracted id; empty when unsafe/unavailable
};

}  // namespace actuator::protocol
