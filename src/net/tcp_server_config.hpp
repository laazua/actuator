#pragma once

#include "net/logger.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

namespace actuator::net {

enum class TlsClientAuthMode : uint8_t {
    Off = 0,
    Required = 1,
};

struct TcpServerTlsConfig {
    bool enabled = false;
    std::string cert_file;  // used for startup load only; never log value
    std::string key_file;   // used for startup load only; never log value
    std::string ca_file;    // used for startup load only; never log value
    TlsClientAuthMode client_auth = TlsClientAuthMode::Off;
};

struct TcpServerConfig {
    std::string bind_address = "127.0.0.1";
    uint16_t port = 0;
    int backlog = 128;
    size_t max_connections = 1024;
    size_t read_buffer_size = 8192;
    size_t max_write_queue_bytes = 64 * 1024;
    size_t max_tls_rbio_bytes = 128 * 1024;
    int epoll_max_events = 64;
    int poll_timeout_ms = 100;
    std::shared_ptr<actuator::log::Logger> logger;
    TcpServerTlsConfig tls;
};

}  // namespace actuator::net
