#pragma once

#include "auth/auth_state.hpp"
#include "auth/authenticator.hpp"
#include "net/logger.hpp"
#include "protocol/protocol.hpp"

#include <cstdint>
#include <string_view>

namespace actuator::auth {

// Connection-level brute-force limit: after this many credential failures on an
// unauthenticated connection the gate asks the caller to close it.
inline constexpr std::uint32_t kMaxAuthFailures = 5;

struct GateResult {
    bool handled = false;          // true: response produced, do not dispatch business
    protocol::Response response;   // valid when handled
    bool close_after_send = false; // true: send response, then close (auth failure limit)
};

class AuthGate {
public:
    AuthGate(Authenticator authenticator, log::Logger* logger = nullptr);

    [[nodiscard]] GateResult Process(ConnectionAuthState& state,
                                     const protocol::Request& request,
                                     uint64_t conn_id) const;

    [[nodiscard]] static bool IsAuthRequest(const protocol::Request& request) noexcept;

private:
    Authenticator authenticator_;
    log::Logger* logger_ = nullptr;
};

}  // namespace actuator::auth