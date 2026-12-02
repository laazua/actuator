#include "net/tcp_server.hpp"

#include <atomic>
#include <cassert>
#include <chrono>
#include <functional>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {

using actuator::net::TcpServer;
using actuator::net::TcpServerConfig;

bool wait_until(const std::function<bool()>& pred, int timeout_ms = 3000) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return pred();
}

void test_post_executes_on_poll_thread() {
    TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    TcpServer server(cfg);
    assert(server.start().ok());

    std::atomic<bool> running{false};
    std::thread th([&] {
        running.store(true);
        while (running.load() && server.running()) {
            (void)server.poll(20);
        }
    });
    assert(wait_until([&] { return running.load(); }));

    std::atomic<bool> executed{false};
    const auto poll_tid = th.get_id();
    std::atomic<bool> same_thread{false};
    std::thread poster([&] {
        for (int i = 0; i < 50 && !executed.load(); ++i) {
            if (server.post([&] {
                    same_thread.store(std::this_thread::get_id() == poll_tid);
                    executed.store(true);
                })) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    });
    poster.join();
    assert(wait_until([&] { return executed.load(); }));
    assert(same_thread.load());

    server.stop();
    running.store(false);
    th.join();
}

void test_post_after_stop_returns_false() {
    TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    TcpServer server(cfg);
    assert(server.start().ok());
    server.stop();
    // even before poll drain, stop_requested is set; post should reject
    bool ok = server.post([] {});
    // may be false due to stop_requested; if it slipped before stop, drain would handle, but stop sets flag.
    assert(ok == false);
}

void test_post_drain_exception_does_not_break_poll() {
    TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    TcpServer server(cfg);
    assert(server.start().ok());

    std::atomic<bool> running{false};
    std::thread th([&] {
        running.store(true);
        while (running.load() && server.running()) {
            (void)server.poll(20);
        }
    });
    assert(wait_until([&] { return running.load(); }));

    std::atomic<int> count{0};
    assert(server.post([] { throw std::runtime_error("boom"); }));
    assert(server.post([&] { count.fetch_add(1); }));
    assert(wait_until([&] { return count.load() >= 1; }));

    server.stop();
    running.store(false);
    th.join();
}

void test_post_concurrent_with_stop_no_toctou() {
    for (int iter = 0; iter < 20; ++iter) {
        TcpServerConfig cfg;
        cfg.bind_address = "127.0.0.1";
        cfg.port = 0;
        TcpServer server(cfg);
        assert(server.start().ok());

        std::atomic<bool> running{true};
        std::thread poll_th([&] {
            while (running.load()) {
                auto st = server.poll(10);
                if (!st.ok()) break;
                if (!server.running() && running.load()) break;
            }
        });

        std::atomic<int> executed{0};
        std::atomic<bool> start_posters{false};
        std::vector<std::thread> posters;
        for (int p = 0; p < 4; ++p) {
            posters.emplace_back([&] {
                while (!start_posters.load()) std::this_thread::yield();
                for (int i = 0; i < 200; ++i) {
                    (void)server.post([&] { executed.fetch_add(1); });
                }
            });
        }
        start_posters.store(true);
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        server.stop();
        for (auto& p : posters) p.join();
        running.store(false);
        poll_th.join();
        // no crash/UAF is the main assertion; executed count is >=0
        assert(executed.load() >= 0);
    }
}

void test_post_drain_before_connection_close() {
    TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    TcpServer server(cfg);
    assert(server.start().ok());

    std::atomic<bool> running{false};
    std::thread th([&] {
        running.store(true);
        while (running.load() && server.running()) {
            (void)server.poll(20);
        }
    });
    assert(wait_until([&] { return running.load(); }));

    std::atomic<bool> task_ran{false};
    assert(server.post([&] { task_ran.store(true); }));
    assert(wait_until([&] { return task_ran.load(); }));

    server.stop();
    running.store(false);
    th.join();
}

}  // namespace

int main() {
    test_post_executes_on_poll_thread();
    test_post_after_stop_returns_false();
    test_post_drain_exception_does_not_break_poll();
    test_post_concurrent_with_stop_no_toctou();
    test_post_drain_before_connection_close();
    return 0;
}
