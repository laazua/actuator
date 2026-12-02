#include "net/tcp_server.hpp"

#include <cassert>
#include <string>

namespace {

void test_defaults() {
    actuator::net::TcpServerConfig cfg;
    assert(cfg.bind_address == "127.0.0.1");
    assert(cfg.port == 0);
    assert(cfg.backlog == 128);
    assert(cfg.max_connections == 1024);
    assert(cfg.read_buffer_size == 8192);
    assert(cfg.max_write_queue_bytes == 64 * 1024);
    assert(cfg.epoll_max_events == 64);
    assert(cfg.poll_timeout_ms == 100);
    assert(!cfg.logger);
}

void test_invalid_configs_rejected() {
    {
        actuator::net::TcpServerConfig cfg;
        cfg.bind_address = "";
        actuator::net::TcpServer server(cfg);
        auto st = server.start();
        assert(!st.ok());
    }
    {
        actuator::net::TcpServerConfig cfg;
        cfg.backlog = 0;
        actuator::net::TcpServer server(cfg);
        assert(!server.start().ok());
    }
    {
        actuator::net::TcpServerConfig cfg;
        cfg.max_connections = 0;
        actuator::net::TcpServer server(cfg);
        assert(!server.start().ok());
    }
    {
        actuator::net::TcpServerConfig cfg;
        cfg.read_buffer_size = 0;
        actuator::net::TcpServer server(cfg);
        assert(!server.start().ok());
    }
    {
        actuator::net::TcpServerConfig cfg;
        cfg.max_write_queue_bytes = 0;
        actuator::net::TcpServer server(cfg);
        assert(!server.start().ok());
    }
    {
        actuator::net::TcpServerConfig cfg;
        cfg.epoll_max_events = 0;
        actuator::net::TcpServer server(cfg);
        assert(!server.start().ok());
    }
}

void test_port_zero_valid() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    actuator::net::TcpServer server(cfg);
    auto st = server.start();
    assert(st.ok());
    assert(server.local_port() != 0);
    server.stop();
}

}  // namespace

int main() {
    test_defaults();
    test_invalid_configs_rejected();
    test_port_zero_valid();
    return 0;
}
