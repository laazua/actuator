#pragma once

#include "protocol/frame_codec.hpp"

#include <memory>

namespace actuator::auth {

struct ConnectionAuthState {
    bool authenticated = false;
};

struct ConnectionProtocolState {
    std::shared_ptr<protocol::FrameDecoder> decoder;
    ConnectionAuthState auth;
};

}  // namespace actuator::auth