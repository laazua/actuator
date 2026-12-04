#pragma once

#include "protocol/frame_codec.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

namespace actuator::upload {
struct ConnectionUploadState;
}
namespace actuator::command {
struct ConnectionCommandState;
}

namespace actuator::auth {

enum class AuthSource : uint8_t {
    None = 0,
    Password = 1,
    Mtls = 2,
};

inline constexpr size_t kMaxPeerIdentityBytes = 128;

struct ConnectionAuthState {
    bool authenticated = false;
    std::uint32_t auth_failures = 0;  // credential failures while unauthenticated; reset on password success
    AuthSource auth_source = AuthSource::None;
    std::string peer_identity;  // sanitized, bounded; set for mTLS preauth
};

struct ConnectionProtocolState {
    std::shared_ptr<protocol::FrameDecoder> decoder;
    ConnectionAuthState auth;
    std::shared_ptr<actuator::upload::ConnectionUploadState> uploads;
    std::shared_ptr<actuator::command::ConnectionCommandState> commands;
};

}  // namespace actuator::auth