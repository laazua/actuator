#pragma once

#include "protocol/frame_codec.hpp"

#include <cstdint>
#include <memory>

namespace actuator::upload {
struct ConnectionUploadState;
}
namespace actuator::command {
struct ConnectionCommandState;
}

namespace actuator::auth {

struct ConnectionAuthState {
    bool authenticated = false;
    std::uint32_t auth_failures = 0;  // credential failures while unauthenticated; reset on success
};

struct ConnectionProtocolState {
    std::shared_ptr<protocol::FrameDecoder> decoder;
    ConnectionAuthState auth;
    std::shared_ptr<actuator::upload::ConnectionUploadState> uploads;
    std::shared_ptr<actuator::command::ConnectionCommandState> commands;
};

}  // namespace actuator::auth