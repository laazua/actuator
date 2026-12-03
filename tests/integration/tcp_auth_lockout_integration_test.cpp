#include "dispatch/connection_handler.hpp"
#include "net/tcp_server.hpp"
#include "protocol/frame_codec.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

constexpr const char* kUser = "admin";
constexpr const char* kCredential = "s3cret";
constexpr const char* kWrongCredential = "wrong-credential-value";

class CaptureLogger : public actuator::log::Logger {
public:
    void log(actuator::log::LogLevel level, std::string_view message) override {
        std::lock_guard<std::mutex> lock(mu_);
        entries_.emplace_back(level, std::string(message));
    }

    [[nodiscard]] bool contains(std::string_view needle) const {
        std::lock_guard<std::mutex> lock(mu_);
        for (const auto& entry : entries_) {
            if (entry.second.find(needle) != std::string::npos) {
                return true;
            }
        }
        return false;
    }

    [[nodiscard]] std::vector<std::string> snapshot() const {
        std::lock_guard<std::mutex> lock(mu_);
        std::vector<std::string> out;
        out.reserve(entries_.size());
        for (const auto& entry : entries_) {
            out.push_back(entry.second);
        }
        return out;
    }

private:
    mutable std::mutex mu_;
    std::vector<std::pair<actuator::log::LogLevel, std::string>> entries_;
};

bool wait_until(const std::function<bool()>& pred, int timeout_ms = 5000) {
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    while (Clock::now() < deadline) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return pred();
}

int connect_to(uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    return fd;
}

bool send_all(int fd, std::span<const std::byte> data) {
    size_t sent = 0;
    while (sent < data.size()) {
        const ssize_t n =
            ::send(fd, reinterpret_cast<const char*>(data.data()) + sent, data.size() - sent, MSG_NOSIGNAL);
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

enum class RecvState { Data, Timeout, Closed };

RecvState recv_chunk(int fd, std::vector<std::byte>& out, int timeout_ms) {
    timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    out.assign(8192, std::byte{0});
    while (true) {
        const ssize_t n = ::recv(fd, out.data(), out.size(), 0);
        if (n > 0) {
            out.resize(static_cast<size_t>(n));
            return RecvState::Data;
        }
        if (n == 0) {
            out.clear();
            return RecvState::Closed;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            out.clear();
            return RecvState::Timeout;
        }
        out.clear();
        return RecvState::Closed;
    }
}

std::vector<std::byte> to_bytes(std::string_view s) {
    std::vector<std::byte> out(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        out[i] = static_cast<std::byte>(static_cast<unsigned char>(s[i]));
    }
    return out;
}

std::string to_string_bytes(const std::vector<std::byte>& b) {
    std::string s(b.size(), '\0');
    for (size_t i = 0; i < b.size(); ++i) {
        s[i] = static_cast<char>(std::to_integer<unsigned char>(b[i]));
    }
    return s;
}

std::vector<std::byte> encode_frame(std::string_view body) {
    actuator::protocol::FrameEncoder enc;
    auto b = to_bytes(body);
    auto [st, frame] = enc.encode(std::span<const std::byte>(b.data(), b.size()));
    assert(st.ok());
    return frame;
}

struct Resp {
    bool ok = false;
    std::string id;
    std::string code;
};

Resp parse_resp(const std::vector<std::byte>& body) {
    auto j = nlohmann::json::parse(to_string_bytes(body));
    Resp r;
    r.ok = j.value("ok", false);
    r.id = j.value("id", std::string{});
    r.code = j.value("code", std::string{});
    return r;
}

void send_frame(int fd, std::string_view req_json) {
    auto frame = encode_frame(req_json);
    assert(send_all(fd, std::span<const std::byte>(frame.data(), frame.size())));
}

std::string login_json(const std::string& id, const std::string& credential) {
    return R"({"v":1,"id":")" + id + R"(","type":"auth.login","payload":{"username":")" + kUser +
           R"(","credential":")" + credential + R"("}})";
}

Resp send_login(int fd, const std::string& id, const std::string& credential, int timeout_ms = 5000) {
    send_frame(fd, login_json(id, credential));
    actuator::protocol::FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    const bool got = wait_until(
        [&] {
            std::vector<std::byte> chunk;
            if (recv_chunk(fd, chunk, 100) != RecvState::Data) {
                return false;
            }
            auto st = dec.push(std::span<const std::byte>(chunk.data(), chunk.size()), frames);
            assert(st.ok());
            return !frames.empty();
        },
        timeout_ms);
    assert(got);
    assert(frames.size() >= 1);
    return parse_resp(frames[0]);
}

// Drain every response until the peer closes, or max_ms elapses.
struct DrainedResponses {
    std::vector<Resp> responses;
    bool closed = false;
};

DrainedResponses drain_until_closed(int fd, int max_ms = 3000) {
    actuator::protocol::FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    DrainedResponses out;
    const auto deadline = Clock::now() + std::chrono::milliseconds(max_ms);
    while (Clock::now() < deadline) {
        std::vector<std::byte> chunk;
        const RecvState st = recv_chunk(fd, chunk, 200);
        if (st == RecvState::Closed) {
            out.closed = true;
            break;
        }
        if (st == RecvState::Timeout) {
            continue;
        }
        auto push_st = dec.push(std::span<const std::byte>(chunk.data(), chunk.size()), frames);
        assert(push_st.ok());
        for (auto& body : frames) {
            out.responses.push_back(parse_resp(body));
        }
        frames.clear();
    }
    return out;
}

bool wait_closed(int fd, int timeout_ms = 3000) {
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    while (Clock::now() < deadline) {
        std::vector<std::byte> chunk;
        if (recv_chunk(fd, chunk, 100) == RecvState::Closed) {
            return true;
        }
    }
    char b = 0;
    const ssize_t n = ::send(fd, &b, 1, MSG_NOSIGNAL);
    return n < 0;
}

struct ServerFixture {
    std::shared_ptr<CaptureLogger> logger = std::make_shared<CaptureLogger>();
    std::optional<actuator::dispatch::ConnectionHandler> handler;
    std::unique_ptr<actuator::net::TcpServer> server;
    std::thread thread;
    std::atomic<bool> running{false};

    ServerFixture() {
        actuator::net::TcpServerConfig cfg;
        cfg.bind_address = "127.0.0.1";
        cfg.port = 0;
        cfg.logger = logger;

        actuator::dispatch::ConnectionHandlerConfig hcfg;
        hcfg.auth_user = kUser;
        hcfg.auth_credential = kCredential;
        hcfg.logger = logger.get();
        auto deps = std::make_shared<actuator::dispatch::ConnectionHandlerDeps>();
        handler = actuator::dispatch::ConnectionHandler::Create(hcfg, std::move(deps));
        assert(handler.has_value());

        server = std::make_unique<actuator::net::TcpServer>(cfg, handler->MakeCallbacks());
        assert(server->start().ok());

        thread = std::thread([this] {
            running.store(true);
            while (running.load()) {
                auto st = server->poll(20);
                if (!st.ok() || !server->running()) {
                    break;
                }
            }
            running.store(false);
        });
        assert(wait_until([this] { return running.load(); }));
    }

    ~ServerFixture() {
        server->stop();
        if (thread.joinable()) {
            thread.join();
        }
    }

    [[nodiscard]] uint16_t port() const { return server->local_port(); }
};

void test_four_failures_keep_connection_usable() {
    ServerFixture fx;
    int fd = connect_to(fx.port());

    for (int i = 1; i <= 4; ++i) {
        const std::string id = "f" + std::to_string(i);
        auto r = send_login(fd, id, kWrongCredential);
        assert(!r.ok);
        assert(r.id == id);
        assert(r.code == "UNAUTHORIZED");
    }
    auto ok = send_login(fd, "ok", kCredential);
    assert(ok.ok);
    assert(ok.code == "OK");

    ::close(fd);
}

void test_fifth_failure_closes_after_response() {
    ServerFixture fx;
    int fd = connect_to(fx.port());

    for (int i = 1; i <= 4; ++i) {
        auto r = send_login(fd, "f" + std::to_string(i), kWrongCredential);
        assert(r.code == "UNAUTHORIZED");
    }
    auto fifth = send_login(fd, "f5", kWrongCredential);
    assert(!fifth.ok);
    assert(fifth.id == "f5");
    assert(fifth.code == "UNAUTHORIZED");
    assert(wait_closed(fd));
    assert(wait_until([&] { return fx.logger->contains("reason=auth_failure_limit"); }));

    ::close(fd);
}

void test_sticky_batch_drops_frames_after_lockout() {
    ServerFixture fx;
    int fd = connect_to(fx.port());

    for (int i = 1; i <= 4; ++i) {
        auto r = send_login(fd, "f" + std::to_string(i), kWrongCredential);
        assert(r.code == "UNAUTHORIZED");
    }

    // One write containing the 5th (locks out) and 6th (must be dropped) frames.
    auto batch = encode_frame(login_json("f5", kWrongCredential));
    auto extra = encode_frame(login_json("f6", kWrongCredential));
    batch.insert(batch.end(), extra.begin(), extra.end());
    assert(send_all(fd, std::span<const std::byte>(batch.data(), batch.size())));

    const auto drained = drain_until_closed(fd);
    assert(drained.closed);
    for (const auto& r : drained.responses) {
        assert(r.id != "f6");
    }
    assert(wait_until([&] { return fx.logger->contains("reason=auth_failure_limit"); }));

    ::close(fd);
}

void test_success_then_bad_login_not_counted() {
    ServerFixture fx;
    int fd = connect_to(fx.port());

    for (int i = 1; i <= 4; ++i) {
        auto r = send_login(fd, "f" + std::to_string(i), kWrongCredential);
        assert(r.code == "UNAUTHORIZED");
    }
    auto ok = send_login(fd, "ok", kCredential);
    assert(ok.code == "OK");

    auto bad = send_login(fd, "after", kWrongCredential);
    assert(bad.code == "UNAUTHORIZED");
    // Authenticated connection must stay open: no lockout counting after success.
    auto still_ok = send_login(fd, "ok2", kCredential);
    assert(still_ok.code == "OK");

    ::close(fd);
}

void test_connections_are_isolated() {
    ServerFixture fx;
    int fd_a = connect_to(fx.port());
    int fd_b = connect_to(fx.port());

    for (int i = 1; i <= 4; ++i) {
        auto ra = send_login(fd_a, "a" + std::to_string(i), kWrongCredential);
        assert(ra.code == "UNAUTHORIZED");
        auto rb = send_login(fd_b, "b" + std::to_string(i), kWrongCredential);
        assert(rb.code == "UNAUTHORIZED");
    }
    auto b5 = send_login(fd_b, "b5", kWrongCredential);
    assert(b5.code == "UNAUTHORIZED");
    assert(wait_closed(fd_b));

    auto a_ok = send_login(fd_a, "a-ok", kCredential);
    assert(a_ok.code == "OK");

    ::close(fd_a);
    ::close(fd_b);
}

void test_invalid_format_never_locks_out() {
    ServerFixture fx;
    int fd = connect_to(fx.port());

    for (int i = 0; i < 6; ++i) {
        const std::string id = "bad" + std::to_string(i);
        // Missing credential -> INVALID_REQUEST, never counted as a credential failure.
        send_frame(fd, R"({"v":1,"id":")" + id + R"(","type":"auth.login","payload":{"username":"admin"}})");
        actuator::protocol::FrameDecoder dec;
        std::vector<std::vector<std::byte>> frames;
        const bool got = wait_until([&] {
            std::vector<std::byte> chunk;
            if (recv_chunk(fd, chunk, 100) != RecvState::Data) {
                return false;
            }
            auto st = dec.push(std::span<const std::byte>(chunk.data(), chunk.size()), frames);
            assert(st.ok());
            return !frames.empty();
        });
        assert(got);
        auto r = parse_resp(frames[0]);
        assert(r.code == "INVALID_REQUEST");
    }

    auto ok = send_login(fd, "ok", kCredential);
    assert(ok.code == "OK");

    ::close(fd);
}

void test_authenticated_connection_never_locks_out() {
    ServerFixture fx;
    int fd = connect_to(fx.port());

    auto ok = send_login(fd, "ok", kCredential);
    assert(ok.code == "OK");
    for (int i = 0; i < 6; ++i) {
        auto r = send_login(fd, "bad" + std::to_string(i), kWrongCredential);
        assert(r.code == "UNAUTHORIZED");
    }
    send_frame(fd, R"({"v":1,"id":"ping1","type":"ping","payload":{}})");
    actuator::protocol::FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    const bool got = wait_until([&] {
        std::vector<std::byte> chunk;
        if (recv_chunk(fd, chunk, 100) != RecvState::Data) {
            return false;
        }
        auto st = dec.push(std::span<const std::byte>(chunk.data(), chunk.size()), frames);
        assert(st.ok());
        return !frames.empty();
    });
    assert(got);
    auto ping = parse_resp(frames[0]);
    assert(ping.ok);
    assert(ping.code == "OK");

    ::close(fd);
}

void test_lockout_logs_are_redacted() {
    ServerFixture fx;
    int fd = connect_to(fx.port());
    for (int i = 1; i <= 5; ++i) {
        auto r = send_login(fd, "f" + std::to_string(i), kWrongCredential);
        assert(r.code == "UNAUTHORIZED");
    }
    assert(wait_closed(fd));
    assert(wait_until([&] { return fx.logger->contains("reason=auth_failure_limit"); }));

    bool saw_lockout = false;
    for (const auto& m : fx.logger->snapshot()) {
        if (m.find("event=auth_lockout") != std::string::npos) {
            saw_lockout = true;
            assert(m.find("conn_id=") != std::string::npos);
            assert(m.find("request_id=f5") != std::string::npos);
            assert(m.find("type=auth.login") != std::string::npos);
            assert(m.find("code=UNAUTHORIZED") != std::string::npos);
            assert(m.find("reason=auth_failure_limit") != std::string::npos);
            assert(m.find("fails=5") != std::string::npos);
        }
    }
    assert(saw_lockout);
    std::size_t close_with_reason = 0;
    std::size_t close_total = 0;
    for (const auto& m : fx.logger->snapshot()) {
        if (m.find("event=close") != std::string::npos) {
            ++close_total;
            if (m.find("reason=auth_failure_limit") != std::string::npos) {
                ++close_with_reason;
            }
        }
    }
    assert(close_total == 1);
    assert(close_with_reason == 1);

    for (const auto& m : fx.logger->snapshot()) {
        assert(m.find(kUser) == std::string::npos);
        assert(m.find(kCredential) == std::string::npos);
        assert(m.find(kWrongCredential) == std::string::npos);
        assert(m.find("payload=") == std::string::npos);
        assert(m.find("credential=") == std::string::npos);
    }

    ::close(fd);
}

}  // namespace

int main() {
    test_four_failures_keep_connection_usable();
    test_fifth_failure_closes_after_response();
    test_sticky_batch_drops_frames_after_lockout();
    test_success_then_bad_login_not_counted();
    test_connections_are_isolated();
    test_invalid_format_never_locks_out();
    test_authenticated_connection_never_locks_out();
    test_lockout_logs_are_redacted();
    return 0;
}
