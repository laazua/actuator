#include "net/logger.hpp"
#include "net/tcp_server.hpp"
#include "protocol/frame_codec.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <any>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

class CaptureLogger : public actuator::log::Logger {
public:
    void log(actuator::log::LogLevel level, std::string_view message) override {
        std::lock_guard<std::mutex> lock(mu_);
        entries_.push_back({level, std::string(message)});
    }

    [[nodiscard]] std::vector<std::pair<actuator::log::LogLevel, std::string>> entries() const {
        std::lock_guard<std::mutex> lock(mu_);
        return entries_;
    }

    [[nodiscard]] bool contains(std::string_view needle) const {
        std::lock_guard<std::mutex> lock(mu_);
        for (const auto& [_, msg] : entries_) {
            if (msg.find(needle) != std::string::npos) {
                return true;
            }
        }
        return false;
    }

private:
    mutable std::mutex mu_;
    std::vector<std::pair<actuator::log::LogLevel, std::string>> entries_;
};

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

std::vector<std::byte> recv_some(int fd, size_t max_bytes = 4096, int timeout_ms = 2000) {
    set_recv_timeout(fd, timeout_ms);
    std::vector<std::byte> out(max_bytes);
    const ssize_t n = ::recv(fd, out.data(), max_bytes, 0);
    if (n <= 0) {
        out.clear();
        return out;
    }
    out.resize(static_cast<size_t>(n));
    return out;
}

bool wait_until(const std::function<bool()>& pred, int timeout_ms = 3000) {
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

std::vector<std::byte> to_bytes(std::string_view s) {
    std::vector<std::byte> out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
    }
    return out;
}

std::vector<std::byte> encode_body(std::string_view body,
                                   const actuator::protocol::FrameCodecConfig& cfg = {}) {
    actuator::protocol::FrameEncoder enc(cfg);
    auto b = to_bytes(body);
    auto [st, frame] = enc.encode(std::span<const std::byte>(b.data(), b.size()));
    assert(st.ok());
    return frame;
}

void test_loopback_single_frame_echo() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;

    actuator::protocol::FrameEncoder encoder;
    actuator::net::Callbacks cbs;
    cbs.on_accept = [](actuator::net::Connection& conn) {
        conn.context() = std::make_shared<actuator::protocol::FrameDecoder>();
    };
    cbs.on_data = [&encoder](actuator::net::Connection& conn, std::span<const std::byte> data) {
        auto& dec = *std::any_cast<std::shared_ptr<actuator::protocol::FrameDecoder>&>(conn.context());
        std::vector<std::vector<std::byte>> frames;
        auto st = dec.push(data, frames);
        if (!st.ok()) {
            conn.close();
            return;
        }
        for (auto& body : frames) {
            auto [est, out] = encoder.encode(std::span<const std::byte>(body.data(), body.size()));
            assert(est.ok());
            auto sst = conn.send(std::span<const std::byte>(out.data(), out.size()));
            assert(sst.ok());
        }
    };
    cbs.on_close = [](actuator::net::Connection& conn, std::string_view) { conn.context().reset(); };

    actuator::net::TcpServer server(cfg, cbs);
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int cfd = connect_to(server.local_port());
    auto req = encode_body("hello-f003");
    assert(send_all(cfd, std::span<const std::byte>(req.data(), req.size())));

    actuator::protocol::FrameDecoder client_dec;
    std::vector<std::vector<std::byte>> got_frames;
    assert(wait_until([&] {
        auto chunk = recv_some(cfd, 4096, 200);
        if (!chunk.empty()) {
            auto st = client_dec.push(std::span<const std::byte>(chunk.data(), chunk.size()), got_frames);
            assert(st.ok());
        }
        return !got_frames.empty();
    }));
    assert(got_frames.size() == 1);
    assert(got_frames[0] == to_bytes("hello-f003"));

    ::close(cfd);
    server.stop();
    th.join();
}

void test_loopback_sticky_packets() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;

    std::mutex mu;
    std::vector<std::vector<std::byte>> received;
    actuator::net::Callbacks cbs;
    cbs.on_accept = [](actuator::net::Connection& conn) {
        conn.context() = std::make_shared<actuator::protocol::FrameDecoder>();
    };
    cbs.on_data = [&mu, &received](actuator::net::Connection& conn, std::span<const std::byte> data) {
        auto& dec = *std::any_cast<std::shared_ptr<actuator::protocol::FrameDecoder>&>(conn.context());
        std::vector<std::vector<std::byte>> frames;
        auto st = dec.push(data, frames);
        if (!st.ok()) {
            conn.close();
            return;
        }
        if (!frames.empty()) {
            std::lock_guard<std::mutex> lock(mu);
            for (auto& f : frames) {
                received.push_back(std::move(f));
            }
        }
    };

    actuator::net::TcpServer server(cfg, cbs);
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int cfd = connect_to(server.local_port());
    auto f1 = encode_body("first");
    auto f2 = encode_body("second");
    std::vector<std::byte> wire;
    wire.insert(wire.end(), f1.begin(), f1.end());
    wire.insert(wire.end(), f2.begin(), f2.end());
    assert(send_all(cfd, std::span<const std::byte>(wire.data(), wire.size())));

    assert(wait_until([&] {
        std::lock_guard<std::mutex> lock(mu);
        return received.size() == 2;
    }));
    {
        std::lock_guard<std::mutex> lock(mu);
        assert(received[0] == to_bytes("first"));
        assert(received[1] == to_bytes("second"));
    }

    ::close(cfd);
    server.stop();
    th.join();
}

void test_loopback_split_packet() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;

    std::mutex mu;
    std::vector<std::vector<std::byte>> received;
    actuator::net::Callbacks cbs;
    cbs.on_accept = [](actuator::net::Connection& conn) {
        conn.context() = std::make_shared<actuator::protocol::FrameDecoder>();
    };
    cbs.on_data = [&mu, &received](actuator::net::Connection& conn, std::span<const std::byte> data) {
        auto& dec = *std::any_cast<std::shared_ptr<actuator::protocol::FrameDecoder>&>(conn.context());
        std::vector<std::vector<std::byte>> frames;
        auto st = dec.push(data, frames);
        if (!st.ok()) {
            conn.close();
            return;
        }
        if (!frames.empty()) {
            std::lock_guard<std::mutex> lock(mu);
            for (auto& f : frames) {
                received.push_back(std::move(f));
            }
        }
    };

    actuator::net::TcpServer server(cfg, cbs);
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int cfd = connect_to(server.local_port());
    auto frame = encode_body("split-me-up");
    for (size_t i = 0; i < frame.size(); ++i) {
        assert(send_all(cfd, std::span<const std::byte>(&frame[i], 1)));
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    assert(wait_until([&] {
        std::lock_guard<std::mutex> lock(mu);
        return received.size() == 1;
    }));
    {
        std::lock_guard<std::mutex> lock(mu);
        assert(received[0] == to_bytes("split-me-up"));
    }

    ::close(cfd);
    server.stop();
    th.join();
}

void test_loopback_oversized_frame_rejected() {
    auto capture = std::make_shared<CaptureLogger>();
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    cfg.logger = capture;

    const std::string sentinel = "SUPER_SECRET_PAYLOAD_SHOULD_NOT_BE_LOGGED";
    actuator::protocol::FrameCodecConfig pcfg;
    pcfg.max_body_size = 8;

    std::atomic<bool> closed{false};
    actuator::net::Callbacks cbs;
    cbs.on_accept = [pcfg, capture](actuator::net::Connection& conn) {
        auto dec = std::make_shared<actuator::protocol::FrameDecoder>(pcfg);
        dec->set_audit_logger(capture.get(), conn.id());
        conn.context() = dec;
    };
    cbs.on_data = [sentinel](actuator::net::Connection& conn, std::span<const std::byte> data) {
        auto& dec = *std::any_cast<std::shared_ptr<actuator::protocol::FrameDecoder>&>(conn.context());
        std::vector<std::vector<std::byte>> frames;
        auto st = dec.push(data, frames);
        if (!st.ok()) {
            conn.close();
            return;
        }
        (void)sentinel;
    };
    cbs.on_close = [&closed](actuator::net::Connection& conn, std::string_view) {
        closed.store(true);
        conn.context().reset();
    };

    actuator::net::TcpServer server(cfg, cbs);
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int cfd = connect_to(server.local_port());
    // header declares 9 bytes (>8), followed by sentinel bytes
    std::vector<std::byte> wire;
    wire.push_back(std::byte{0x00});
    wire.push_back(std::byte{0x00});
    wire.push_back(std::byte{0x00});
    wire.push_back(std::byte{0x09});
    auto payload = to_bytes(sentinel);
    wire.insert(wire.end(), payload.begin(), payload.end());
    (void)send_all(cfd, std::span<const std::byte>(wire.data(), wire.size()));

    assert(wait_until([&] { return closed.load(); }, 3000));

    // verify src FrameDecoder logged decode error metadata but not payload
    assert(wait_until(
        [&] {
            return capture->contains("event=protocol_error") && capture->contains("stage=frame_decode") &&
                   capture->contains("request_id=<unknown>") && capture->contains("conn_id=");
        },
        3000));
    assert(!capture->contains(sentinel));

    // connection should be closed by server: recv should return 0 or error
    set_recv_timeout(cfd, 500);
    char buf[16];
    const ssize_t n = ::recv(cfd, buf, sizeof(buf), 0);
    assert(n <= 0);

    ::close(cfd);
    server.stop();
    th.join();
}

void test_loopback_multiple_clients_frames() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;

    actuator::protocol::FrameEncoder encoder;
    actuator::net::Callbacks cbs;
    cbs.on_accept = [](actuator::net::Connection& conn) {
        conn.context() = std::make_shared<actuator::protocol::FrameDecoder>();
    };
    cbs.on_data = [&encoder](actuator::net::Connection& conn, std::span<const std::byte> data) {
        auto& dec = *std::any_cast<std::shared_ptr<actuator::protocol::FrameDecoder>&>(conn.context());
        std::vector<std::vector<std::byte>> frames;
        auto st = dec.push(data, frames);
        if (!st.ok()) {
            conn.close();
            return;
        }
        for (auto& body : frames) {
            auto [est, out] = encoder.encode(std::span<const std::byte>(body.data(), body.size()));
            assert(est.ok());
            (void)conn.send(std::span<const std::byte>(out.data(), out.size()));
        }
    };

    actuator::net::TcpServer server(cfg, cbs);
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int c1 = connect_to(server.local_port());
    int c2 = connect_to(server.local_port());

    auto m1 = encode_body("client-1");
    auto m2 = encode_body("client-2");
    assert(send_all(c1, std::span<const std::byte>(m1.data(), m1.size())));
    assert(send_all(c2, std::span<const std::byte>(m2.data(), m2.size())));

    auto recv_frame = [](int fd, std::string_view expected) {
        actuator::protocol::FrameDecoder dec;
        std::vector<std::vector<std::byte>> frames;
        bool ok = wait_until([&] {
            auto chunk = recv_some(fd, 4096, 200);
            if (!chunk.empty()) {
                auto st = dec.push(std::span<const std::byte>(chunk.data(), chunk.size()), frames);
                assert(st.ok());
            }
            return !frames.empty();
        });
        assert(ok);
        assert(frames[0] == to_bytes(expected));
    };

    recv_frame(c1, "client-1");
    recv_frame(c2, "client-2");

    ::close(c1);
    ::close(c2);
    server.stop();
    th.join();
}

}  // namespace

int main() {
    test_loopback_single_frame_echo();
    test_loopback_sticky_packets();
    test_loopback_split_packet();
    test_loopback_oversized_frame_rejected();
    test_loopback_multiple_clients_frames();
    return 0;
}
