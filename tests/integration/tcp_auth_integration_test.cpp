#include "auth/auth_gate.hpp"
#include "auth/auth_state.hpp"
#include "auth/authenticator.hpp"
#include "command/command_dispatcher.hpp"
#include "command/command_executor.hpp"
#include "command/command_idempotency.hpp"
#include "net/tcp_server.hpp"
#include "protocol/frame_codec.hpp"
#include "protocol/protocol_codec.hpp"
#include "upload/upload_dispatcher.hpp"
#include "upload/upload_executor.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <any>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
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
    nlohmann::json data = nlohmann::json::object();
};

DecodedResponse parse_response_body(const std::vector<std::byte>& body) {
    auto j = nlohmann::json::parse(to_string(body));
    DecodedResponse r;
    r.ok = j.value("ok", false);
    r.id = j.value("id", std::string{});
    r.code = j.value("code", std::string{});
    r.msg = j.value("msg", std::string{});
    if (j.contains("data") && j["data"].is_object()) {
        r.data = j["data"];
    }
    return r;
}

void send_frame(int fd, std::string_view req_json) {
    auto frame = encode_frame(req_json);
    assert(send_all(fd, std::span<const std::byte>(frame.data(), frame.size())));
}

void recv_one_response(int fd, DecodedResponse& out) {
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

void send_request_and_get_response(int fd, std::string_view req_json, DecodedResponse& out) {
    send_frame(fd, req_json);
    recv_one_response(fd, out);
}

struct DispatchContext {
    actuator::command::CommandExecutor* exec = nullptr;
    actuator::command::CommandDispatcher* disp = nullptr;
    actuator::upload::UploadExecutor* upload_exec = nullptr;
    actuator::upload::UploadDispatcher* upload_disp = nullptr;
    actuator::net::TcpServer* server = nullptr;
    std::filesystem::path upload_root;
};

actuator::net::Callbacks make_auth_callbacks(const std::string& user, const std::string& cred,
                                             std::shared_ptr<DispatchContext> dctx = nullptr) {
    auto auth = actuator::auth::Authenticator::Create(actuator::auth::AuthConfig{user, cred, 256, 256});
    assert(auth.ok());
    auto gate = std::make_shared<actuator::auth::AuthGate>(std::move(*auth.value), nullptr);

    actuator::net::Callbacks cbs;
    cbs.on_accept = [](actuator::net::Connection& conn) {
        auto state = std::make_shared<actuator::auth::ConnectionProtocolState>();
        state->decoder = std::make_shared<actuator::protocol::FrameDecoder>();
        conn.context() = state;
    };
    cbs.on_data = [gate, dctx](actuator::net::Connection& conn, std::span<const std::byte> data) {
        auto& state = *std::any_cast<std::shared_ptr<actuator::auth::ConnectionProtocolState>&>(conn.context());
        static thread_local actuator::protocol::ProtocolCodec codec;
        actuator::protocol::FrameEncoder encoder;
        std::vector<std::vector<std::byte>> frames;
        auto st = state.decoder->push(data, frames);
        if (!st.ok()) {
            conn.close();
            return;
        }
        for (auto& body : frames) {
            auto req = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
            actuator::protocol::Response resp;
            bool send_resp = true;
            if (!req.ok()) {
                resp = codec.make_error(req.error.request_id, req.error.code, req.error.msg, req.error.field);
            } else {
                auto gr = gate->Process(state.auth, *req.value, conn.id());
                if (gr.handled) {
                    resp = std::move(gr.response);
                } else if (req.value->type == "command.exec" && dctx && dctx->disp != nullptr) {
                    if (!state.commands) {
                        state.commands = std::make_shared<actuator::command::ConnectionCommandState>();
                    }
                    auto dr = dctx->disp->Dispatch(*req.value, conn.id(), conn.fd(), state.commands);
                    if (dr.async_started) {
                        send_resp = false;
                    } else if (dr.has_immediate) {
                        resp = std::move(dr.immediate_response);
                    } else {
                        resp = codec.make_ok(req.value->id, nlohmann::json::object());
                    }
                } else if (req.value->type == "file.upload" && dctx && dctx->upload_disp != nullptr) {
                    if (!state.uploads) {
                        state.uploads = std::make_shared<actuator::upload::ConnectionUploadState>();
                    }
                    auto ur = dctx->upload_disp->Dispatch(*req.value, conn.id(), conn.fd(), state.uploads);
                    if (ur.async_started) {
                        send_resp = false;
                    } else if (ur.has_immediate) {
                        resp = std::move(ur.immediate_response);
                    } else {
                        resp = codec.make_ok(req.value->id, nlohmann::json::object());
                    }
                } else {
                    resp = codec.make_ok(req.value->id, nlohmann::json::object());
                }
            }
            if (!send_resp) {
                continue;
            }
            auto bytes = codec.serialize_response(resp);
            assert(bytes.ok());
            auto [est, out] = encoder.encode(std::span<const std::byte>(bytes.value->data(), bytes.value->size()));
            assert(est.ok());
            auto sst = conn.send(std::span<const std::byte>(out.data(), out.size()));
            assert(sst.ok());
        }
    };
    cbs.on_close = [dctx](actuator::net::Connection& conn, std::string_view) {
        try {
            auto& state = *std::any_cast<std::shared_ptr<actuator::auth::ConnectionProtocolState>&>(conn.context());
            if (dctx && dctx->upload_disp && state.uploads) {
                dctx->upload_disp->AbortConnectionUploads(*state.uploads, conn.id());
            }
        } catch (...) {
        }
        conn.context().reset();
    };
    return cbs;
}

void test_unauthenticated_command_exec_rejected() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    actuator::net::TcpServer server(cfg, make_auth_callbacks("admin", "s3cret"));
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int fd = connect_to(server.local_port());
    DecodedResponse resp;
    send_request_and_get_response(fd, R"({"v":1,"id":"r1","type":"command.exec","payload":{}})", resp);
    assert(resp.ok == false);
    assert(resp.code == "UNAUTHORIZED");

    // connection remains usable
    DecodedResponse resp2;
    send_request_and_get_response(fd, R"({"v":1,"id":"r2","type":"command.exec","payload":{}})", resp2);
    assert(resp2.code == "UNAUTHORIZED");

    ::close(fd);
    server.stop();
    th.join();
}

void test_auth_login_success_then_command_exec_allowed() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    auto dctx = std::make_shared<DispatchContext>();
    actuator::command::CommandExecutor exec;
    actuator::net::TcpServer server(cfg, make_auth_callbacks("admin", "s3cret", dctx));
    actuator::command::CommandDispatcher disp(server, exec, actuator::protocol::ProtocolCodec{});
    dctx->exec = &exec;
    dctx->disp = &disp;
    dctx->server = &server;
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int fd = connect_to(server.local_port());
    DecodedResponse login;
    send_request_and_get_response(fd, R"({"v":1,"id":"l1","type":"auth.login","payload":{"username":"admin","credential":"s3cret"}})", login);
    assert(login.ok == true);
    assert(login.code == "OK");
    assert(login.data.value("authenticated", false) == true);

    DecodedResponse cmd;
    send_request_and_get_response(fd, R"({"v":1,"id":"c1","type":"command.exec","payload":{"command":"/bin/true","args":[]}})", cmd);
    assert(cmd.ok == true);
    assert(cmd.code == "OK");
    assert(cmd.data.value("exit_code", -999) == 0);
    assert(cmd.data.value("timed_out", true) == false);

    ::close(fd);
    server.stop();
    th.join();
    exec.stop();
}

void test_auth_login_wrong_credential() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    actuator::net::TcpServer server(cfg, make_auth_callbacks("admin", "s3cret"));
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int fd = connect_to(server.local_port());
    DecodedResponse resp;
    send_request_and_get_response(fd, R"({"v":1,"id":"l1","type":"auth.login","payload":{"username":"admin","credential":"wrong"}})", resp);
    assert(resp.ok == false);
    assert(resp.code == "UNAUTHORIZED");
    assert(resp.id == "l1");

    ::close(fd);
    server.stop();
    th.join();
}

void test_auth_login_invalid_format() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    actuator::net::TcpServer server(cfg, make_auth_callbacks("admin", "s3cret"));
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int fd = connect_to(server.local_port());
    DecodedResponse resp;
    send_request_and_get_response(fd, R"({"v":1,"id":"l1","type":"auth.login","payload":{"username":"admin"}})", resp);
    assert(resp.ok == false);
    assert(resp.code == "INVALID_REQUEST");

    DecodedResponse resp2;
    send_request_and_get_response(fd, R"({"v":1,"id":"l2","type":"auth.login","payload":{"username":1,"credential":"s3cret"}})", resp2);
    assert(resp2.code == "INVALID_REQUEST");

    ::close(fd);
    server.stop();
    th.join();
}

void test_auth_login_repeat_idempotent() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    auto dctx = std::make_shared<DispatchContext>();
    actuator::command::CommandExecutor exec;
    actuator::net::TcpServer server(cfg, make_auth_callbacks("admin", "s3cret", dctx));
    actuator::command::CommandDispatcher disp(server, exec, actuator::protocol::ProtocolCodec{});
    dctx->exec = &exec;
    dctx->disp = &disp;
    dctx->server = &server;
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int fd = connect_to(server.local_port());
    DecodedResponse r1;
    send_request_and_get_response(fd, R"({"v":1,"id":"l1","type":"auth.login","payload":{"username":"admin","credential":"s3cret"}})", r1);
    assert(r1.code == "OK");
    DecodedResponse r2;
    send_request_and_get_response(fd, R"({"v":1,"id":"l2","type":"auth.login","payload":{"username":"admin","credential":"s3cret"}})", r2);
    assert(r2.code == "OK");

    // wrong repeat does not downgrade
    DecodedResponse bad;
    send_request_and_get_response(fd, R"({"v":1,"id":"l3","type":"auth.login","payload":{"username":"admin","credential":"bad"}})", bad);
    assert(bad.code == "UNAUTHORIZED");
    DecodedResponse cmd;
    send_request_and_get_response(fd, R"({"v":1,"id":"c1","type":"command.exec","payload":{"command":"/bin/true","args":[]}})", cmd);
    assert(cmd.code == "OK");
    assert(cmd.data.value("exit_code", -999) == 0);

    ::close(fd);
    server.stop();
    th.join();
    exec.stop();
}

void test_disconnect_clears_auth_state() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    actuator::net::TcpServer server(cfg, make_auth_callbacks("admin", "s3cret"));
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int fd1 = connect_to(server.local_port());
    DecodedResponse login;
    send_request_and_get_response(fd1, R"({"v":1,"id":"l1","type":"auth.login","payload":{"username":"admin","credential":"s3cret"}})", login);
    assert(login.code == "OK");
    ::close(fd1);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    int fd2 = connect_to(server.local_port());
    DecodedResponse cmd;
    send_request_and_get_response(fd2, R"({"v":1,"id":"c1","type":"command.exec","payload":{}})", cmd);
    assert(cmd.code == "UNAUTHORIZED");

    ::close(fd2);
    server.stop();
    th.join();
}

void test_unauth_ping_rejected_after_auth_allowed() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    actuator::net::TcpServer server(cfg, make_auth_callbacks("admin", "s3cret"));
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int fd = connect_to(server.local_port());
    DecodedResponse ping1;
    send_request_and_get_response(fd, R"({"v":1,"id":"p1","type":"ping","payload":{}})", ping1);
    assert(ping1.code == "UNAUTHORIZED");

    DecodedResponse login;
    send_request_and_get_response(fd, R"({"v":1,"id":"l1","type":"auth.login","payload":{"username":"admin","credential":"s3cret"}})", login);
    assert(login.code == "OK");

    DecodedResponse ping2;
    send_request_and_get_response(fd, R"({"v":1,"id":"p2","type":"ping","payload":{}})", ping2);
    assert(ping2.code == "OK");

    ::close(fd);
    server.stop();
    th.join();
}

void test_error_response_has_no_credential_echo() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    actuator::net::TcpServer server(cfg, make_auth_callbacks("admin", "s3cret"));
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    const std::string secret = "s3cret";
    const std::string wrong = "wrong-secret-value";
    std::string req = std::string(R"({"v":1,"id":"r1","type":"auth.login","payload":{"username":"admin","credential":")") +
                      wrong + R"("}})";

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
    assert(resp_text.find(wrong) == std::string::npos);

    ::close(fd);
    server.stop();
    th.join();
}

void test_f003_f004_compat_invalid_json_still_rejected() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    actuator::net::TcpServer server(cfg, make_auth_callbacks("admin", "s3cret"));
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int fd = connect_to(server.local_port());
    DecodedResponse resp;
    send_request_and_get_response(fd, "{not-json", resp);
    assert(resp.code == "INVALID_JSON");

    ::close(fd);
    server.stop();
    th.join();
}

void test_sticky_and_split_auth_requests() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    auto dctx = std::make_shared<DispatchContext>();
    actuator::command::CommandExecutor exec;
    actuator::net::TcpServer server(cfg, make_auth_callbacks("admin", "s3cret", dctx));
    actuator::command::CommandDispatcher disp(server, exec, actuator::protocol::ProtocolCodec{});
    dctx->exec = &exec;
    dctx->disp = &disp;
    dctx->server = &server;
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    // sticky: login + command.exec
    {
        int fd = connect_to(server.local_port());
        auto f1 = encode_frame(R"({"v":1,"id":"l1","type":"auth.login","payload":{"username":"admin","credential":"s3cret"}})");
        auto f2 = encode_frame(R"({"v":1,"id":"c1","type":"command.exec","payload":{"command":"/bin/true","args":[]}})");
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
        assert(r1.id == "l1" && r1.code == "OK");
        assert(r2.id == "c1" && r2.code == "OK");
        ::close(fd);
    }

    // split: auth.login
    {
        int fd = connect_to(server.local_port());
        auto frame = encode_frame(R"({"v":1,"id":"ls","type":"auth.login","payload":{"username":"admin","credential":"s3cret"}})");
        for (size_t i = 0; i < frame.size(); ++i) {
            assert(send_all(fd, std::span<const std::byte>(&frame[i], 1)));
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        DecodedResponse resp;
        recv_one_response(fd, resp);
        assert(resp.id == "ls");
        assert(resp.code == "OK");
        ::close(fd);
    }

    server.stop();
    th.join();
    exec.stop();
}

void test_concurrent_connections_independent_auth_state() {
    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    auto dctx = std::make_shared<DispatchContext>();
    actuator::command::CommandExecutor exec;
    actuator::net::TcpServer server(cfg, make_auth_callbacks("admin", "s3cret", dctx));
    actuator::command::CommandDispatcher disp(server, exec, actuator::protocol::ProtocolCodec{});
    dctx->exec = &exec;
    dctx->disp = &disp;
    dctx->server = &server;
    assert(server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(server, running); });
    assert(wait_until([&] { return running.load(); }));

    int fd_a = connect_to(server.local_port());
    int fd_b = connect_to(server.local_port());

    DecodedResponse login_a;
    send_request_and_get_response(fd_a, R"({"v":1,"id":"la","type":"auth.login","payload":{"username":"admin","credential":"s3cret"}})", login_a);
    assert(login_a.code == "OK");

    DecodedResponse cmd_a;
    send_request_and_get_response(fd_a, R"({"v":1,"id":"ca","type":"command.exec","payload":{"command":"/bin/true","args":[]}})", cmd_a);
    assert(cmd_a.code == "OK");

    DecodedResponse cmd_b;
    send_request_and_get_response(fd_b, R"({"v":1,"id":"cb","type":"command.exec","payload":{}})", cmd_b);
    assert(cmd_b.code == "UNAUTHORIZED");

    ::close(fd_a);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    DecodedResponse cmd_b2;
    send_request_and_get_response(fd_b, R"({"v":1,"id":"cb2","type":"command.exec","payload":{}})", cmd_b2);
    assert(cmd_b2.code == "UNAUTHORIZED");

    ::close(fd_b);
    server.stop();
    th.join();
    exec.stop();
}

}  // namespace

int main() {
    test_unauthenticated_command_exec_rejected();
    test_auth_login_success_then_command_exec_allowed();
    test_auth_login_wrong_credential();
    test_auth_login_invalid_format();
    test_auth_login_repeat_idempotent();
    test_disconnect_clears_auth_state();
    test_unauth_ping_rejected_after_auth_allowed();
    test_error_response_has_no_credential_echo();
    test_f003_f004_compat_invalid_json_still_rejected();
    test_sticky_and_split_auth_requests();
    test_concurrent_connections_independent_auth_state();
    return 0;
}