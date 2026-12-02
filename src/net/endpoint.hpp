#pragma once

#include <cstdint>
#include <string>

namespace actuator::net {

struct PeerEndpoint {
    std::string address;
    uint16_t port = 0;
};

}  // namespace actuator::net
