#include "net/tcp_server.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cassert>
#include <chrono>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

class CaptureLogger : public actuator::log::Logger {
public:
    void log(actuator::log::LogLevel /*level*/, std::string_view message) override {
        entries.emplace_back(message);
    }
    [[nodiscard]] bool contains(std::string_view needle) const {
        for (const auto& m : entries) {
            if (m.find(needle) != std::string::npos) return true;
        }
        return false;
    }
    std::vector<std::string> entries;
};

int connect_to(uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    assert(rc == 0);
    return fd;
}

bool poll_until(actuator::net::TcpServer& server, const std::function<bool()>& pred, int ms = 2000) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    while (std::chrono::steady_clock::now() < deadline) {
        (void)server.poll(20);
        if (pred()) {
            return true;
        }
    }
    return pred();
}

void test_send_limit_and_close() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    cfg.max_write_queue_bytes = 16;

    bool accepted = false;
    bool limit_ok = false;
    bool empty_ok = false;
    bool closed_send_ok = false;

    actuator::net::Callbacks cbs;
    cbs.on_accept = [&](actuator::net::Connection& conn) {
        accepted = true;
        auto empty = conn.send(std::string_view{});
        empty_ok = empty.ok();

        std::string big(32, 'x');
        auto st = conn.send(std::string_view(big));
        limit_ok = !st.ok();

        conn.close();
        auto st2 = conn.send(std::string_view("abc"));
        closed_send_ok = !st2.ok();
    };

    actuator::net::TcpServer server(cfg, cbs);
    assert(server.start().ok());

    int cfd = connect_to(server.local_port());
    assert(poll_until(server, [&] { return accepted && limit_ok && empty_ok && closed_send_ok; }));

    assert(accepted);
    assert(empty_ok);
    assert(limit_ok);
    assert(closed_send_ok);

    ::close(cfd);
    server.stop();
    (void)server.poll(10);
}

void test_close_with_reason_logged() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    auto logger = std::make_shared<CaptureLogger>();
    cfg.logger = logger;

    int accepted_fd = -1;
    bool closed_after_call = false;
    bool send_after_close_ok = true;

    actuator::net::Callbacks cbs;
    cbs.on_accept = [&](actuator::net::Connection& conn) {
        accepted_fd = conn.fd();
        conn.close("test_reason");
        closed_after_call = conn.closed();
        send_after_close_ok = conn.send(std::string_view("x")).ok();
        conn.close("second_reason");  // must not overwrite the first reason
    };

    actuator::net::TcpServer server(cfg, cbs);
    assert(server.start().ok());

    int cfd = connect_to(server.local_port());
    assert(poll_until(server, [&] {
        return accepted_fd >= 0 && closed_after_call && logger->contains("reason=test_reason");
    }));

    assert(closed_after_call);
    assert(!send_after_close_ok);
    // clean port: never touch the Connection& after poll()/cleanup.
    assert(server.find_connection(accepted_fd) == nullptr);
    assert(!logger->contains("reason=second_reason"));
    assert(logger->contains("event=close"));

    ::close(cfd);
    server.stop();
    (void)server.poll(10);
}

}  // namespace

int main() {
    test_send_limit_and_close();
    test_close_with_reason_logged();
    return 0;
}
