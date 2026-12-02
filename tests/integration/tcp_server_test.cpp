#include "net/tcp_server.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cassert>
#include <chrono>
#include <csignal>
#include <cstring>
#include <functional>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

int connect_to(uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    assert(rc == 0);
    return fd;
}

void set_recv_timeout(int fd, int ms) {
    timeval tv{};
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

bool send_all(int fd, const std::string& data) {
    size_t sent = 0;
    while (sent < data.size()) {
        const ssize_t n = ::send(fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

std::string recv_some(int fd, size_t max_bytes = 4096, int timeout_ms = 2000) {
    set_recv_timeout(fd, timeout_ms);
    std::string out;
    out.resize(max_bytes);
    const ssize_t n = ::recv(fd, out.data(), max_bytes, 0);
    if (n <= 0) {
        return {};
    }
    out.resize(static_cast<size_t>(n));
    return out;
}

bool wait_until(const std::function<bool()>& pred, int timeout_ms = 2000) {
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    while (Clock::now() < deadline) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return pred();
}

void run_server(actuator::net::TcpServer& server, std::atomic<bool>& running) {
    running.store(true);
    while (running.load()) {
        auto st = server.poll(20);
        if (!st.ok()) {
            break;
        }
        if (!server.running()) {
            break;
        }
    }
    running.store(false);
}

void test_start_bind_listen_port0() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    actuator::net::TcpServer server(cfg);
    assert(server.start().ok());
    assert(server.running());
    assert(server.local_port() != 0);
    server.stop();
    (void)server.poll(10);
    assert(!server.running());
}

void test_accept_and_echo_raw_bytes() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;

    actuator::net::Callbacks cbs;
    cbs.on_data = [](actuator::net::Connection& conn, std::span<const std::byte> data) {
        auto st = conn.send(data);
        assert(st.ok());
    };

    actuator::net::TcpServer server(cfg, cbs);
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int cfd = connect_to(server.local_port());
    const std::string msg = "hello-f002";
    assert(send_all(cfd, msg));
    const std::string got = recv_some(cfd, 1024, 2000);
    assert(got == msg);

    ::close(cfd);
    server.stop();
    th.join();
}

void test_multiple_clients() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;

    std::atomic<int> accepted{0};
    actuator::net::Callbacks cbs;
    cbs.on_accept = [&](actuator::net::Connection&) { accepted.fetch_add(1); };
    cbs.on_data = [](actuator::net::Connection& conn, std::span<const std::byte> data) {
        (void)conn.send(data);
    };

    actuator::net::TcpServer server(cfg, cbs);
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    const int kClients = 5;
    std::vector<int> fds;
    for (int i = 0; i < kClients; ++i) {
        fds.push_back(connect_to(server.local_port()));
    }
    assert(wait_until([&] { return accepted.load() == kClients; }));

    for (int i = 0; i < kClients; ++i) {
        std::string msg = "m" + std::to_string(i);
        assert(send_all(fds[i], msg));
        const std::string got = recv_some(fds[i], 128, 2000);
        assert(got == msg);
    }

    for (int fd : fds) {
        ::close(fd);
    }
    server.stop();
    th.join();
}

void test_peer_close_cleanup() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;

    std::atomic<int> closes{0};
    actuator::net::Callbacks cbs;
    cbs.on_close = [&](actuator::net::Connection&, std::string_view reason) {
        if (reason == "peer_closed" || reason == "peer_hup") {
            closes.fetch_add(1);
        }
    };

    actuator::net::TcpServer server(cfg, cbs);
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int cfd = connect_to(server.local_port());
    assert(wait_until([&] { return server.connection_count() == 1; }));
    ::close(cfd);
    assert(wait_until([&] { return closes.load() >= 1; }));
    assert(wait_until([&] { return server.connection_count() == 0; }));

    server.stop();
    th.join();
}

void test_server_stop_graceful_and_idempotent() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;

    std::atomic<int> closed{0};
    actuator::net::Callbacks cbs;
    cbs.on_close = [&](actuator::net::Connection&, std::string_view) { closed.fetch_add(1); };

    actuator::net::TcpServer server(cfg, cbs);
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int cfd = connect_to(server.local_port());
    assert(wait_until([&] { return server.connection_count() == 1; }));

    server.stop();
    th.join();
    assert(!server.running());
    // idempotent
    server.stop();
    server.stop();

    // client should see close or recv failure
    set_recv_timeout(cfd, 500);
    char buf[16];
    const ssize_t n = ::recv(cfd, buf, sizeof(buf), 0);
    assert(n <= 0);
    ::close(cfd);
    (void)closed.load();
}

void test_stop_cross_thread_smoke() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    actuator::net::TcpServer server(cfg);
    assert(server.start().ok());

    std::atomic<bool> started{false};
    std::atomic<bool> exited{false};
    std::thread th([&] {
        started.store(true);
        (void)server.run();
        exited.store(true);
    });
    assert(wait_until([&] { return started.load(); }));
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    server.stop();
    assert(wait_until([&] { return exited.load(); }, 2000));
    th.join();
}

void test_max_connections_limit() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    cfg.max_connections = 1;

    std::atomic<int> accepted{0};
    actuator::net::Callbacks cbs;
    cbs.on_accept = [&](actuator::net::Connection&) { accepted.fetch_add(1); };

    actuator::net::TcpServer server(cfg, cbs);
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int c1 = connect_to(server.local_port());
    assert(wait_until([&] { return accepted.load() == 1; }));
    assert(wait_until([&] { return server.connection_count() == 1; }));

    int c2 = connect_to(server.local_port());
    // server should accept then close due to limit; client sees EOF/reset
    set_recv_timeout(c2, 1000);
    char buf[8];
    ssize_t n = ::recv(c2, buf, sizeof(buf), 0);
    // n == 0 (closed) or -1 (reset/timeout) are acceptable evidence of rejection
    assert(n <= 0);
    assert(server.connection_count() <= 1);

    ::close(c1);
    ::close(c2);
    server.stop();
    th.join();
}

void test_write_queue_limit_integration() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    cfg.max_write_queue_bytes = 8;

    std::atomic<bool> checked{false};
    std::atomic<bool> ok{false};
    actuator::net::Callbacks cbs;
    cbs.on_accept = [&](actuator::net::Connection& conn) {
        auto st = conn.send(std::string_view("0123456789"));
        ok.store(!st.ok());
        checked.store(true);
    };

    actuator::net::TcpServer server(cfg, cbs);
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int cfd = connect_to(server.local_port());
    assert(wait_until([&] { return checked.load(); }));
    assert(ok.load());

    ::close(cfd);
    server.stop();
    th.join();
}

void test_callback_close_no_uaf() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;

    std::atomic<int> data_calls{0};
    std::atomic<int> close_calls{0};
    actuator::net::Callbacks cbs;
    cbs.on_data = [&](actuator::net::Connection& conn, std::span<const std::byte>) {
        data_calls.fetch_add(1);
        conn.close();  // close inside callback; must not UAF/crash
    };
    cbs.on_close = [&](actuator::net::Connection&, std::string_view) { close_calls.fetch_add(1); };

    actuator::net::TcpServer server(cfg, cbs);
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int cfd = connect_to(server.local_port());
    assert(send_all(cfd, "trigger"));
    // send more; server should handle gracefully even if connection closing/closed
    (void)send_all(cfd, "more");
    assert(wait_until([&] { return data_calls.load() >= 1; }));
    assert(wait_until([&] { return close_calls.load() >= 1; }, 2000));
    assert(wait_until([&] { return server.connection_count() == 0; }, 2000));

    ::close(cfd);
    server.stop();
    th.join();
}

void test_send_error_sigpipe_regression() {
    // Ensure process survives when peer closes; implementation uses MSG_NOSIGNAL.

    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;

    std::atomic<bool> accepted{false};
    std::atomic<int> errors{0};
    std::atomic<int> closes{0};
    actuator::net::Callbacks cbs;
    cbs.on_accept = [&](actuator::net::Connection&) { accepted.store(true); };
    cbs.on_error = [&](actuator::net::Connection*, std::string_view, const std::error_code&) { errors.fetch_add(1); };
    cbs.on_close = [&](actuator::net::Connection&, std::string_view) { closes.fetch_add(1); };

    actuator::net::TcpServer server(cfg, cbs);
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int cfd = connect_to(server.local_port());
    assert(wait_until([&] { return accepted.load(); }));

    // Force RST on close to make subsequent server send fail fast.
    linger ling{};
    ling.l_onoff = 1;
    ling.l_linger = 0;
    (void)::setsockopt(cfd, SOL_SOCKET, SO_LINGER, &ling, sizeof(ling));
    ::close(cfd);

    // Give server a moment to observe close/reset, then trigger send via another connection.
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    // New connection: server echoes; also exercises send path after peer reset happened on old conn.
    std::atomic<bool> got_echo{false};
    server.stop();
    th.join();

    // Restart a fresh server to deterministically test send-on-closed-peer path.
    std::atomic<bool> accepted2{false};
    std::atomic<bool> send_done{false};
    actuator::net::Callbacks cbs2;
    cbs2.on_accept = [&](actuator::net::Connection& conn) {
        accepted2.store(true);
        // Client will close; spin a few sends to hit EPIPE/ECONNRESET path.
        for (int i = 0; i < 200; ++i) {
            auto st = conn.send(std::string(1024, 'x'));
            if (!st.ok() || conn.closed()) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        send_done.store(true);
    };
    actuator::net::TcpServer server2(cfg, cbs2);
    assert(server2.start().ok());
    std::atomic<bool> running2{false};
    std::thread th2([&] { run_server(server2, running2); });
    assert(wait_until([&] { return running2.load(); }));

    int cfd2 = connect_to(server2.local_port());
    // close immediately with RST
    linger ling2{};
    ling2.l_onoff = 1;
    ling2.l_linger = 0;
    (void)::setsockopt(cfd2, SOL_SOCKET, SO_LINGER, &ling2, sizeof(ling2));
    ::close(cfd2);

    assert(wait_until([&] { return accepted2.load(); }, 2000));
    assert(wait_until([&] { return send_done.load(); }, 3000));

    // If we reached here, process survived (no SIGPIPE kill).
    server2.stop();
    th2.join();
    (void)errors.load();
    (void)closes.load();
    (void)got_echo;
}

void test_eagain_large_transfer() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    cfg.max_write_queue_bytes = 1024 * 1024;

    actuator::net::Callbacks cbs;
    cbs.on_data = [](actuator::net::Connection& conn, std::span<const std::byte> data) {
        // echo back; large payloads exercise partial write / EPOLLOUT path
        (void)conn.send(data);
    };

    actuator::net::TcpServer server(cfg, cbs);
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int cfd = connect_to(server.local_port());
    std::string payload(256 * 1024, 'a');
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<char>('a' + (i % 26));
    }
    assert(send_all(cfd, payload));

    std::string got;
    got.reserve(payload.size());
    const auto deadline = Clock::now() + std::chrono::milliseconds(5000);
    while (got.size() < payload.size() && Clock::now() < deadline) {
        std::string chunk = recv_some(cfd, 8192, 500);
        if (!chunk.empty()) {
            got.append(chunk);
        }
    }
    assert(got == payload);

    ::close(cfd);
    server.stop();
    th.join();
}

}  // namespace

int main() {
    test_start_bind_listen_port0();
    test_accept_and_echo_raw_bytes();
    test_multiple_clients();
    test_peer_close_cleanup();
    test_server_stop_graceful_and_idempotent();
    test_stop_cross_thread_smoke();
    test_max_connections_limit();
    test_write_queue_limit_integration();
    test_callback_close_no_uaf();
    test_send_error_sigpipe_regression();
    test_eagain_large_transfer();
    std::cout << "tcp_server_integration_test: PASS\n";
    return 0;
}
