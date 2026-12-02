#include "net/logger.hpp"
#include "net/tcp_server.hpp"
#include "protocol/frame_codec.hpp"
#include "protocol/protocol_codec.hpp"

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
    std::vector<std::byte> out(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        out[i] = static_cast<std::byte>(static_cast<unsigned char>(s[i]));
    }
    return out;
}

std::string to_string(const std::vector<std::byte>& b) {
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

struct DecodedResponse {
    bool ok = false;
    std::string id;
    std::string code;
    std::string msg;
};

DecodedResponse parse_response_body(const std::vector<std::byte>& body) {
    auto j = nlohmann::json::parse(to_string(body));
    DecodedResponse r;
    r.ok = j.value("ok", false);
    r.id = j.value("id", std::string{});
    r.code = j.value("code", std::string{});
    r.msg = j.value("msg", std::string{});
    return r;
}

void send_request_and_get_response(int fd, std::string_view req_json, DecodedResponse& out) {
    auto frame = encode_frame(req_json);
    assert(send_all(fd, std::span<const std::byte>(frame.data(), frame.size())));

    actuator::protocol::FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    const bool got = wait_until([&] {
        auto chunk = recv_some(fd, 4096, 200);
        if (!chunk.empty()) {
            auto st = dec.push(std::span<const std::byte>(chunk.data(), chunk.size()), frames);
            assert(st.ok());
        }
        return !frames.empty();
    });
    assert(got);
    assert(frames.size() == 1);
    out = parse_response_body(frames[0]);
}

actuator::net::Callbacks make_protocol_callbacks() {
    actuator::net::Callbacks cbs;
    cbs.on_accept = [](actuator::net::Connection& conn) {
        conn.context() = std::make_shared<actuator::protocol::FrameDecoder>();
    };
    cbs.on_data = [](actuator::net::Connection& conn, std::span<const std::byte> data) {
        auto& dec = *std::any_cast<std::shared_ptr<actuator::protocol::FrameDecoder>&>(conn.context());
        static thread_local actuator::protocol::ProtocolCodec codec;
        actuator::protocol::FrameEncoder encoder;
        std::vector<std::vector<std::byte>> frames;
        auto st = dec.push(data, frames);
        if (!st.ok()) {
            conn.close();
            return;
        }
        for (auto& body : frames) {
            auto req = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
            actuator::protocol::Response resp;
            if (!req.ok()) {
                resp = codec.make_error(req.error.request_id, req.error.code, req.error.msg, req.error.field);
            } else {
                // F-004: no business execution; echo ok with minimal data.
                resp = codec.make_ok(req.value->id, nlohmann::json::object());
            }
            auto bytes = codec.serialize_response(resp);
            assert(bytes.ok());
            auto [est, out] = encoder.encode(std::span<const std::byte>(bytes.value->data(), bytes.value->size()));
            assert(est.ok());
            auto sst = conn.send(std::span<const std::byte>(out.data(), out.size()));
            assert(sst.ok());
        }
    };
    cbs.on_close = [](actuator::net::Connection& conn, std::string_view) { conn.context().reset(); };
    return cbs;
}

void test_loopback_valid_request_gets_response() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    actuator::net::TcpServer server(cfg, make_protocol_callbacks());
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int fd = connect_to(server.local_port());
    DecodedResponse resp;
    send_request_and_get_response(fd, R"({"v":1,"id":"r1","type":"command.exec","payload":{}})", resp);
    assert(resp.ok == true);
    assert(resp.id == "r1");
    assert(resp.code == "OK");

    ::close(fd);
    server.stop();
    th.join();
}

void test_loopback_invalid_json_returns_error_response() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    actuator::net::TcpServer server(cfg, make_protocol_callbacks());
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int fd = connect_to(server.local_port());
    DecodedResponse resp;
    send_request_and_get_response(fd, "{not-json", resp);
    assert(resp.ok == false);
    assert(resp.code == "INVALID_JSON");
    assert(resp.id == "");

    ::close(fd);
    server.stop();
    th.join();
}

void test_loopback_unknown_type_returns_error() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    actuator::net::TcpServer server(cfg, make_protocol_callbacks());
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int fd = connect_to(server.local_port());
    DecodedResponse resp;
    send_request_and_get_response(fd, R"({"v":1,"id":"r-unk","type":"no.such","payload":{}})", resp);
    assert(resp.ok == false);
    assert(resp.code == "UNKNOWN_TYPE");
    assert(resp.id == "r-unk");

    ::close(fd);
    server.stop();
    th.join();
}

void test_loopback_invalid_id_error_returns_empty_id() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    actuator::net::TcpServer server(cfg, make_protocol_callbacks());
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int fd = connect_to(server.local_port());
    DecodedResponse resp;
    send_request_and_get_response(fd, R"({"v":1,"id":123,"type":"command.exec","payload":{}})", resp);
    assert(resp.ok == false);
    assert(resp.code == "INVALID_REQUEST");
    assert(resp.id == "");

    ::close(fd);
    server.stop();
    th.join();
}

void test_loopback_sticky_two_requests() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    actuator::net::TcpServer server(cfg, make_protocol_callbacks());
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int fd = connect_to(server.local_port());
    auto f1 = encode_frame(R"({"v":1,"id":"r1","type":"command.exec","payload":{}})");
    auto f2 = encode_frame(R"({"v":1,"id":"r2","type":"command.exec","payload":{}})");
    std::vector<std::byte> wire;
    wire.insert(wire.end(), f1.begin(), f1.end());
    wire.insert(wire.end(), f2.begin(), f2.end());
    assert(send_all(fd, std::span<const std::byte>(wire.data(), wire.size())));

    actuator::protocol::FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    const bool got = wait_until([&] {
        auto chunk = recv_some(fd, 4096, 200);
        if (!chunk.empty()) {
            auto st = dec.push(std::span<const std::byte>(chunk.data(), chunk.size()), frames);
            assert(st.ok());
        }
        return frames.size() >= 2;
    });
    assert(got);
    auto r1 = parse_response_body(frames[0]);
    auto r2 = parse_response_body(frames[1]);
    assert(r1.id == "r1");
    assert(r1.code == "OK");
    assert(r2.id == "r2");
    assert(r2.code == "OK");

    ::close(fd);
    server.stop();
    th.join();
}

void test_loopback_split_request() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    actuator::net::TcpServer server(cfg, make_protocol_callbacks());
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int fd = connect_to(server.local_port());
    auto frame = encode_frame(R"({"v":1,"id":"split","type":"command.exec","payload":{"x":1}})");
    for (size_t i = 0; i < frame.size(); ++i) {
        assert(send_all(fd, std::span<const std::byte>(&frame[i], 1)));
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    actuator::protocol::FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    const bool got = wait_until([&] {
        auto chunk = recv_some(fd, 4096, 200);
        if (!chunk.empty()) {
            auto st = dec.push(std::span<const std::byte>(chunk.data(), chunk.size()), frames);
            assert(st.ok());
        }
        return !frames.empty();
    });
    assert(got);
    auto resp = parse_response_body(frames[0]);
    assert(resp.id == "split");
    assert(resp.code == "OK");

    ::close(fd);
    server.stop();
    th.join();
}

void test_loopback_oversized_frame_rejected_by_f003() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;

    std::atomic<bool> closed{false};
    actuator::net::Callbacks cbs;
    cbs.on_accept = [](actuator::net::Connection& conn) {
        actuator::protocol::FrameCodecConfig pcfg;
        pcfg.max_body_size = 64;
        conn.context() = std::make_shared<actuator::protocol::FrameDecoder>(pcfg);
    };
    cbs.on_data = [](actuator::net::Connection& conn, std::span<const std::byte> data) {
        auto& dec = *std::any_cast<std::shared_ptr<actuator::protocol::FrameDecoder>&>(conn.context());
        std::vector<std::vector<std::byte>> frames;
        auto st = dec.push(data, frames);
        if (!st.ok()) {
            conn.close();
            return;
        }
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

    int fd = connect_to(server.local_port());
    // length 65 > 64
    std::vector<std::byte> wire = {std::byte{0}, std::byte{0}, std::byte{0}, std::byte{65}};
    wire.resize(4 + 65, std::byte{'a'});
    (void)send_all(fd, std::span<const std::byte>(wire.data(), wire.size()));

    assert(wait_until([&] { return closed.load(); }, 3000));
    set_recv_timeout(fd, 500);
    char buf[16];
    const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    assert(n <= 0);

    ::close(fd);
    server.stop();
    th.join();
}

void test_error_response_has_no_payload_echo() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    actuator::net::TcpServer server(cfg, make_protocol_callbacks());
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    const std::string secret = "TOP_SECRET_TOKEN";
    std::string req = std::string(R"({"v":1,"id":"r1","type":"no.such","payload":{"k":")") + secret +
                      R"("},"auth":{"t":")" + secret + R"("}})";

    int fd = connect_to(server.local_port());
    auto frame = encode_frame(req);
    assert(send_all(fd, std::span<const std::byte>(frame.data(), frame.size())));

    actuator::protocol::FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    const bool got = wait_until([&] {
        auto chunk = recv_some(fd, 4096, 200);
        if (!chunk.empty()) {
            auto st = dec.push(std::span<const std::byte>(chunk.data(), chunk.size()), frames);
            assert(st.ok());
        }
        return !frames.empty();
    });
    assert(got);
    auto resp_text = to_string(frames[0]);
    assert(resp_text.find(secret) == std::string::npos);
    auto j = nlohmann::json::parse(resp_text);
    assert(j["ok"] == false);
    assert(j["code"] == "UNKNOWN_TYPE");
    assert(j["id"] == "r1");

    ::close(fd);
    server.stop();
    th.join();
}

}  // namespace

int main() {
    test_loopback_valid_request_gets_response();
    test_loopback_invalid_json_returns_error_response();
    test_loopback_unknown_type_returns_error();
    test_loopback_invalid_id_error_returns_empty_id();
    test_loopback_sticky_two_requests();
    test_loopback_split_request();
    test_loopback_oversized_frame_rejected_by_f003();
    test_error_response_has_no_payload_echo();
    return 0;
}
