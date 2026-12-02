#pragma once

#include "protocol/protocol_error.hpp"
#include "protocol/protocol_limits.hpp"

#include <nlohmann/json.hpp>

#include <optional>
#include <string>
#include <utility>

namespace actuator::protocol {

struct Request {
    int v = kProtocolVersion;
    std::string id;
    std::string type;
    nlohmann::json payload = nlohmann::json::object();
    std::optional<nlohmann::json> auth;  // F-005 placeholder; F-004 does not validate credentials
};

struct Response {
    int v = kProtocolVersion;
    std::string id;
    bool ok = true;
    ProtocolErrorCode code = ProtocolErrorCode::Ok;
    std::string msg = "ok";
    nlohmann::json data = nlohmann::json::object();
    std::optional<nlohmann::json> error;
};

template <typename T>
struct ProtocolResult {
    std::optional<T> value;
    ProtocolError error;

    [[nodiscard]] bool ok() const noexcept { return value.has_value(); }

    [[nodiscard]] static ProtocolResult Success(T v) {
        ProtocolResult r;
        r.value = std::move(v);
        r.error = ProtocolError{ProtocolErrorCode::Ok, std::string(ErrorCodeMessage(ProtocolErrorCode::Ok)), "", ""};
        return r;
    }

    [[nodiscard]] static ProtocolResult Fail(ProtocolError e) {
        ProtocolResult r;
        r.error = std::move(e);
        return r;
    }
};

}  // namespace actuator::protocol
