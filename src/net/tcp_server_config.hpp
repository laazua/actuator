#pragma once

#include "net/logger.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

namespace actuator::net {

struct TcpServerConfig {
    std::string bind_address = "127.0.0.1";
    uint16_t port = 0;
    int backlog = 128;
    size_t max_connections = 1024;
    size_t read_buffer_size = 8192;
    size_t max_write_queue_bytes = 64 * 1024;
    int epoll_max_events = 64;
    int poll_timeout_ms = 100;
    std::shared_ptr<actuator::log::Logger> logger;
};

}  // namespace actuator::net
