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
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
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
    assert(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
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
        ssize_t n = ::send(fd, reinterpret_cast<const char*>(data.data()) + sent, data.size() - sent, MSG_NOSIGNAL);
        if (n > 0) { sent += static_cast<size_t>(n); continue; }
        if (n < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

std::vector<std::byte> recv_some(int fd, size_t max_bytes = 8192, int timeout_ms = 500) {
    set_recv_timeout(fd, timeout_ms);
    std::vector<std::byte> out(max_bytes);
    ssize_t n = ::recv(fd, out.data(), max_bytes, 0);
    if (n <= 0) { out.clear(); return out; }
    out.resize(static_cast<size_t>(n));
    return out;
}

bool wait_until(const std::function<bool()>& pred, int timeout_ms = 5000) {
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    while (Clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return pred();
}

std::vector<std::byte> to_bytes(std::string_view s) {
    std::vector<std::byte> out(s.size());
    for (size_t i = 0; i < s.size(); ++i) out[i] = static_cast<std::byte>(static_cast<unsigned char>(s[i]));
    return out;
}
std::string to_string(const std::vector<std::byte>& b) {
    std::string s(b.size(), '\0');
    for (size_t i = 0; i < b.size(); ++i) s[i] = static_cast<char>(std::to_integer<unsigned char>(b[i]));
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
    nlohmann::json error = nlohmann::json::object();
    bool has_error = false;
};

DecodedResponse parse_response_body(const std::vector<std::byte>& body) {
    auto j = nlohmann::json::parse(to_string(body));
    DecodedResponse r;
    r.ok = j.value("ok", false);
    r.id = j.value("id", std::string{});
    r.code = j.value("code", std::string{});
    r.msg = j.value("msg", std::string{});
    if (j.contains("data") && j["data"].is_object()) r.data = j["data"];
    if (j.contains("error") && j["error"].is_object()) { r.error = j["error"]; r.has_error = true; }
    return r;
}

void send_frame(int fd, std::string_view req_json) {
    auto frame = encode_frame(req_json);
    assert(send_all(fd, std::span<const std::byte>(frame.data(), frame.size())));
}

void recv_one_response(int fd, DecodedResponse& out, int timeout_ms = 5000) {
    actuator::protocol::FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    const bool got = wait_until([&] {
        auto chunk = recv_some(fd, 8192, 200);
        if (!chunk.empty()) {
            auto st = dec.push(std::span<const std::byte>(chunk.data(), chunk.size()), frames);
            assert(st.ok());
        }
        return !frames.empty();
    }, timeout_ms);
    assert(got);
    out = parse_response_body(frames[0]);
}

void send_request_and_get_response(int fd, std::string_view req_json, DecodedResponse& out, int timeout_ms = 5000) {
    send_frame(fd, req_json);
    recv_one_response(fd, out, timeout_ms);
}

void run_server(actuator::net::TcpServer& server, std::atomic<bool>& running) {
    running.store(true);
    while (running.load()) {
        auto st = server.poll(20);
        if (!st.ok() || !server.running()) break;
    }
    running.store(false);
}

struct DispatchContext {
    actuator::command::CommandExecutor* exec = nullptr;
    actuator::command::CommandDispatcher* disp = nullptr;
    actuator::upload::UploadExecutor* upload_exec = nullptr;
    actuator::upload::UploadDispatcher* upload_disp = nullptr;
};

actuator::net::Callbacks make_callbacks(std::shared_ptr<DispatchContext> dctx) {
    auto auth = actuator::auth::Authenticator::Create(actuator::auth::AuthConfig{"admin", "s3cret", 256, 256});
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
        if (!st.ok()) { conn.close(); return; }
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
                } else if (req.value->type == "command.exec" && dctx && dctx->disp) {
                    if (!state.commands) {
                        state.commands = std::make_shared<actuator::command::ConnectionCommandState>();
                    }
                    auto dr = dctx->disp->Dispatch(*req.value, conn.id(), conn.fd(), state.commands);
                    if (dr.async_started) send_resp = false;
                    else if (dr.has_immediate) resp = std::move(dr.immediate_response);
                    else resp = codec.make_ok(req.value->id, nlohmann::json::object());
                } else if (req.value->type == "file.upload" && dctx && dctx->upload_disp) {
                    if (!state.uploads) state.uploads = std::make_shared<actuator::upload::ConnectionUploadState>();
                    auto ur = dctx->upload_disp->Dispatch(*req.value, conn.id(), conn.fd(), state.uploads);
                    if (ur.async_started) send_resp = false;
                    else if (ur.has_immediate) resp = std::move(ur.immediate_response);
                    else resp = codec.make_ok(req.value->id, nlohmann::json::object());
                } else {
                    resp = codec.make_ok(req.value->id, nlohmann::json::object());
                }
            }
            if (!send_resp) continue;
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
            if (dctx && dctx->upload_disp && state.uploads) dctx->upload_disp->AbortConnectionUploads(*state.uploads, conn.id());
        } catch (...) {}
        conn.context().reset();
    };
    return cbs;
}

struct TestServer {
    std::shared_ptr<DispatchContext> dctx;
    actuator::command::CommandExecConfig ecfg;
    std::unique_ptr<actuator::command::CommandExecutor> exec;
    std::unique_ptr<actuator::net::TcpServer> server;
    std::unique_ptr<actuator::command::CommandDispatcher> disp;
    std::atomic<bool> running{false};
    std::thread th;

    explicit TestServer(actuator::command::CommandExecConfig cfg = {}) : dctx(std::make_shared<DispatchContext>()), ecfg(cfg) {
        exec = std::make_unique<actuator::command::CommandExecutor>(ecfg);
        actuator::net::TcpServerConfig scfg;
        scfg.bind_address = "127.0.0.1";
        scfg.port = 0;
        server = std::make_unique<actuator::net::TcpServer>(scfg, make_callbacks(dctx));
        disp = std::make_unique<actuator::command::CommandDispatcher>(*server, *exec, actuator::protocol::ProtocolCodec{}, ecfg);
        dctx->exec = exec.get();
        dctx->disp = disp.get();
        assert(server->start().ok());
        th = std::thread([this] { run_server(*server, running); });
        assert(wait_until([this] { return running.load(); }));
    }

    uint16_t port() const { return server->local_port(); }

    void stop() {
        server->stop();
        if (th.joinable()) th.join();
        exec->stop();
    }

    ~TestServer() {
        if (server && server->running()) stop();
        else if (th.joinable()) { server->stop(); th.join(); }
        if (exec) exec->stop();
    }
};

void login(int fd) {
    DecodedResponse r;
    send_request_and_get_response(fd, R"({"v":1,"id":"login","type":"auth.login","payload":{"username":"admin","credential":"s3cret"}})", r);
    assert(r.ok && r.code == "OK");
}

void test_auth_then_command_exec_success() {
    TestServer ts;
    int fd = connect_to(ts.port());
    login(fd);
    DecodedResponse r;
    send_request_and_get_response(fd, R"({"v":1,"id":"c1","type":"command.exec","payload":{"command":"/bin/echo","args":["-n","ok"]}})", r);
    assert(r.ok);
    assert(r.code == "OK");
    assert(r.data.value("exit_code", -1) == 0);
    assert(r.data.value("stdout", std::string{}) == "ok");
    assert(r.data.value("timed_out", true) == false);
    ::close(fd);
    ts.stop();
}

void test_unauth_command_exec_rejected() {
    TestServer ts;
    int fd = connect_to(ts.port());
    DecodedResponse r;
    send_request_and_get_response(fd, R"({"v":1,"id":"c1","type":"command.exec","payload":{"command":"/bin/true"}})", r);
    assert(!r.ok);
    assert(r.code == "UNAUTHORIZED");
    ::close(fd);
    ts.stop();
}

void test_command_exec_invalid_payload_rejected() {
    TestServer ts;
    int fd = connect_to(ts.port());
    login(fd);
    DecodedResponse r;
    send_request_and_get_response(fd, R"({"v":1,"id":"c1","type":"command.exec","payload":{"args":["x"]}})", r);
    assert(!r.ok);
    assert(r.code == "INVALID_REQUEST");
    DecodedResponse r2;
    send_request_and_get_response(fd, R"({"v":1,"id":"c2","type":"command.exec","payload":{"command":"/bin/true","unknown":1}})", r2);
    assert(r2.code == "INVALID_REQUEST");
    ::close(fd);
    ts.stop();
}

void test_command_exec_timeout() {
    TestServer ts;
    int fd = connect_to(ts.port());
    login(fd);
    DecodedResponse r;
    send_request_and_get_response(fd, R"({"v":1,"id":"c1","type":"command.exec","payload":{"command":"/bin/sleep","args":["10"],"timeout_ms":100}})", r, 8000);
    assert(!r.ok);
    assert(r.code == "TIMEOUT");
    assert(r.has_error);
    assert(r.error.value("timed_out", false) == true);
    assert(r.error.value("exit_code", 0) == -1);
    ::close(fd);
    ts.stop();
}

void test_command_exec_output_truncated() {
    actuator::command::CommandExecConfig ecfg;
    ecfg.max_stdout_bytes = 32;
    ecfg.max_total_output_bytes = 32;
    TestServer ts(ecfg);
    int fd = connect_to(ts.port());
    login(fd);
    DecodedResponse r;
    send_request_and_get_response(fd, R"({"v":1,"id":"c1","type":"command.exec","payload":{"command":"/bin/sh","args":["-c","yes abcdefghijklmnopqrstuvwxyz | head -n 200"]}})", r, 8000);
    assert(r.ok);
    assert(r.code == "OK");
    assert(r.data.value("truncated", false) == true);
    assert(r.data.value("stdout", std::string{}).size() <= 32);
    ::close(fd);
    ts.stop();
}

void test_command_exec_nonzero_exit() {
    TestServer ts;
    int fd = connect_to(ts.port());
    login(fd);
    DecodedResponse r;
    send_request_and_get_response(fd, R"({"v":1,"id":"c1","type":"command.exec","payload":{"command":"/bin/false"}})", r);
    assert(r.ok);
    assert(r.code == "OK");
    assert(r.data.value("exit_code", 0) != 0);
    ::close(fd);
    ts.stop();
}

void test_command_exec_not_found_fixed_response() {
    TestServer ts;
    int fd = connect_to(ts.port());
    login(fd);
    DecodedResponse r;
    send_request_and_get_response(fd, R"({"v":1,"id":"c1","type":"command.exec","payload":{"command":"/no/such/cmd_xyz"}})", r);
    assert(r.ok);
    assert(r.code == "OK");
    assert(r.data.value("exit_code", 0) == 127);
    assert(r.data.value("stdout", std::string{"x"}) == "");
    assert(r.data.value("stderr", std::string{}) == "exec failed");
    assert(r.data.value("timed_out", true) == false);
    assert(r.data.value("truncated", true) == false);
    ::close(fd);
    ts.stop();
}

void test_command_exec_idempotency_key_dedup_same_request() {
    TestServer ts;
    int fd = connect_to(ts.port());
    login(fd);
    std::string tmp = "/tmp/opencode/cmd_idem_" + std::to_string(::getpid()) + "_" + std::to_string(::time(nullptr)) + ".txt";
    std::filesystem::remove(tmp);
    std::string req1 = std::string(R"({"v":1,"id":"c1","type":"command.exec","payload":{"command":"/bin/sh","args":["-c","echo x >> )") + tmp + R"("],"idempotency_key":"idem-1"}})";
    std::string req2 = std::string(R"({"v":1,"id":"c2","type":"command.exec","payload":{"command":"/bin/sh","args":["-c","echo x >> )") + tmp + R"("],"idempotency_key":"idem-1"}})";
    DecodedResponse r1, r2;
    send_request_and_get_response(fd, req1, r1, 8000);
    send_request_and_get_response(fd, req2, r2, 8000);
    assert(r1.ok && r1.code == "OK");
    assert(r2.ok && r2.code == "OK");
    assert(r2.id == "c2"); // replay uses current request id
    assert(r1.data.value("idempotency_key", std::string{}) == "idem-1");
    assert(r2.data.value("idempotency_key", std::string{}) == "idem-1");
    assert(r1.data.value("exit_code", -1) == r2.data.value("exit_code", -2));
    assert(r1.data.value("stdout", std::string{"a"}) == r2.data.value("stdout", std::string{"b"}));
    assert(r1.data.value("timed_out", true) == r2.data.value("timed_out", false));
    std::ifstream in(tmp);
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    int lines = 0;
    for (char c : content) if (c == '\n') ++lines;
    assert(lines == 1); // F-008: deduped, no second execution
    std::filesystem::remove(tmp);
    ::close(fd);
    ts.stop();
}

void test_command_exec_no_idempotency_key() {
    TestServer ts;
    int fd = connect_to(ts.port());
    login(fd);
    std::string tmp = "/tmp/opencode/cmd_nokey_" + std::to_string(::getpid()) + "_" + std::to_string(::time(nullptr)) + ".txt";
    std::filesystem::remove(tmp);
    std::string req = std::string(R"({"v":1,"id":"c1","type":"command.exec","payload":{"command":"/bin/sh","args":["-c","echo x >> )") + tmp + R"("]}})";
    std::string req2 = std::string(R"({"v":1,"id":"c2","type":"command.exec","payload":{"command":"/bin/sh","args":["-c","echo x >> )") + tmp + R"("]}})";
    DecodedResponse r1, r2;
    send_request_and_get_response(fd, req, r1, 8000);
    send_request_and_get_response(fd, req2, r2, 8000);
    assert(r1.ok);
    assert(r2.ok);
    assert(r1.data.contains("idempotency_key") && r1.data["idempotency_key"].is_null());
    std::ifstream in(tmp);
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    int lines = 0;
    for (char c : content) if (c == '\n') ++lines;
    assert(lines == 2); // no key => no dedup
    std::filesystem::remove(tmp);
    ::close(fd);
    ts.stop();
}

void test_command_exec_idempotency_conflict_different_request() {
    TestServer ts;
    int fd = connect_to(ts.port());
    login(fd);
    DecodedResponse r1, r2;
    send_request_and_get_response(fd, R"({"v":1,"id":"c1","type":"command.exec","payload":{"command":"/bin/echo","args":["a"],"idempotency_key":"k1"}})", r1);
    send_request_and_get_response(fd, R"({"v":1,"id":"c2","type":"command.exec","payload":{"command":"/bin/echo","args":["b"],"idempotency_key":"k1"}})", r2);
    assert(r1.ok && r1.code == "OK");
    assert(!r2.ok);
    assert(r2.code == "CONFLICT");
    assert(r2.has_error);
    assert(r2.error.value("reason", std::string{}) == "idempotency_conflict");
    ::close(fd);
    ts.stop();
}

void test_command_exec_idempotency_inflight_returns_busy() {
    TestServer ts;
    int fd = connect_to(ts.port());
    login(fd);
    send_frame(fd, R"({"v":1,"id":"slow","type":"command.exec","payload":{"command":"/bin/sleep","args":["1"],"timeout_ms":5000,"idempotency_key":"k2"}})");
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    DecodedResponse r2;
    send_request_and_get_response(fd, R"({"v":1,"id":"c2","type":"command.exec","payload":{"command":"/bin/sleep","args":["1"],"timeout_ms":5000,"idempotency_key":"k2"}})", r2, 3000);
    assert(!r2.ok);
    assert(r2.code == "BUSY");
    assert(r2.has_error);
    assert(r2.error.value("reason", std::string{}) == "idempotency_inflight");
    DecodedResponse slow;
    recv_one_response(fd, slow, 8000);
    assert(slow.id == "slow");
    ::close(fd);
    ts.stop();
}

void test_command_exec_policy_reject_forbidden() {
    actuator::command::CommandExecConfig ecfg;
    ecfg.allowed_commands = {"/bin/echo"};
    TestServer ts(ecfg);
    int fd = connect_to(ts.port());
    login(fd);
    DecodedResponse r;
    send_request_and_get_response(fd, R"({"v":1,"id":"c1","type":"command.exec","payload":{"command":"/bin/true"}})", r);
    assert(!r.ok);
    assert(r.code == "FORBIDDEN");
    assert(r.has_error);
    assert(r.error.value("reason", std::string{}) == "command_not_allowed");
    ::close(fd);
    ts.stop();
}

void test_command_exec_completion_post_false_converges() {
    TestServer ts;
    int fd = connect_to(ts.port());
    login(fd);

    std::string tmp = "/tmp/opencode/cmd_postfalse_" + std::to_string(::getpid()) + "_" +
                      std::to_string(::time(nullptr)) + ".txt";
    std::filesystem::remove(tmp);
    std::string payload = std::string(R"({"command":"/bin/sh","args":["-c","echo x >> )") + tmp +
                          R"("],"idempotency_key":"kpf"}})";
    std::string req1 = std::string(R"({"v":1,"id":"pf1","type":"command.exec","payload":)") + payload;

    ts.server->set_fail_post_for_test(true);
    send_frame(fd, req1);

    // Poll deadline: wait for command execution side effect (execution completed) before checking convergence.
    const auto exec_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    bool executed = false;
    while (std::chrono::steady_clock::now() < exec_deadline) {
        std::ifstream in(tmp);
        std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        int lines = 0;
        for (char c : content) if (c == '\n') ++lines;
        if (lines >= 1) { executed = true; break; }
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
    }
    assert(executed);

    ts.server->set_fail_post_for_test(false);

    // Poll for convergence: same key+fp should eventually return dedup hit (not BUSY inflight).
    DecodedResponse hit;
    bool converged = false;
    const auto conv_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (std::chrono::steady_clock::now() < conv_deadline) {
        std::string req = std::string(R"({"v":1,"id":"pf-hit","type":"command.exec","payload":)") + payload;
        send_request_and_get_response(fd, req, hit, 2000);
        if (hit.ok && hit.code == "OK") { converged = true; break; }
        // if still BUSY/inflight, keep polling
        if (hit.code == "BUSY" && hit.has_error &&
            hit.error.value("reason", std::string{}) == "idempotency_inflight") {
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            continue;
        }
        break; // unexpected response
    }
    assert(converged);
    assert(hit.id == "pf-hit"); // response id is current request
    assert(hit.data.value("exit_code", -1) == 0);
    assert(hit.data.value("timed_out", true) == false);
    assert(hit.data.value("idempotency_key", std::string{}) == "kpf");

    // No duplicate side effect
    {
        std::ifstream in(tmp);
        std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        int lines = 0;
        for (char c : content) if (c == '\n') ++lines;
        assert(lines == 1);
    }

    // Same key, different fp -> CONFLICT
    DecodedResponse conflict;
    send_request_and_get_response(fd,
        R"({"v":1,"id":"pf-cf","type":"command.exec","payload":{"command":"/bin/echo","args":["different"],"idempotency_key":"kpf"}})",
        conflict, 3000);
    assert(!conflict.ok);
    assert(conflict.code == "CONFLICT");
    assert(conflict.has_error);
    assert(conflict.error.value("reason", std::string{}) == "idempotency_conflict");

    // Connection still healthy after close/reconnect
    ::close(fd);
    fd = connect_to(ts.port());
    login(fd);
    DecodedResponse ok;
    send_request_and_get_response(fd, R"({"v":1,"id":"pf-ok","type":"command.exec","payload":{"command":"/bin/true"}})", ok, 3000);
    assert(ok.ok && ok.code == "OK");

    std::filesystem::remove(tmp);
    ::close(fd);
    ts.stop();
}

void test_command_exec_does_not_block_other_connections() {
    TestServer ts;
    int fd1 = connect_to(ts.port());
    int fd2 = connect_to(ts.port());
    login(fd1);
    login(fd2);

    send_frame(fd1, R"({"v":1,"id":"slow","type":"command.exec","payload":{"command":"/bin/sleep","args":["1"],"timeout_ms":3000}})");
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    DecodedResponse fast;
    send_request_and_get_response(fd2, R"({"v":1,"id":"fast","type":"command.exec","payload":{"command":"/bin/echo","args":["-n","ok"]}})", fast, 2000);
    assert(fast.ok);
    assert(fast.data.value("stdout", std::string{}) == "ok");

    DecodedResponse slow;
    recv_one_response(fd1, slow, 5000);
    assert(slow.id == "slow");
    ::close(fd1);
    ::close(fd2);
    ts.stop();
}

void test_disconnect_during_execution_no_crash() {
    TestServer ts;
    int fd = connect_to(ts.port());
    login(fd);
    send_frame(fd, R"({"v":1,"id":"c1","type":"command.exec","payload":{"command":"/bin/sleep","args":["1"],"timeout_ms":3000}})");
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    ::close(fd);
    std::this_thread::sleep_for(std::chrono::milliseconds(1500));
    // server should still be alive
    int fd2 = connect_to(ts.port());
    login(fd2);
    DecodedResponse r;
    send_request_and_get_response(fd2, R"({"v":1,"id":"c2","type":"command.exec","payload":{"command":"/bin/true"}})", r);
    assert(r.ok);
    ::close(fd2);
    ts.stop();
}

void test_server_stop_during_execution_no_crash() {
    TestServer ts;
    int fd = connect_to(ts.port());
    login(fd);
    send_frame(fd, R"({"v":1,"id":"c1","type":"command.exec","payload":{"command":"/bin/sleep","args":["2"],"timeout_ms":5000}})");
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    ts.stop(); // should not crash/UAF
    ::close(fd);
}

}  // namespace

int main() {
    test_auth_then_command_exec_success();
    test_unauth_command_exec_rejected();
    test_command_exec_invalid_payload_rejected();
    test_command_exec_timeout();
    test_command_exec_output_truncated();
    test_command_exec_nonzero_exit();
    test_command_exec_not_found_fixed_response();
    test_command_exec_idempotency_key_dedup_same_request();
    test_command_exec_no_idempotency_key();
    test_command_exec_idempotency_conflict_different_request();
    test_command_exec_idempotency_inflight_returns_busy();
    test_command_exec_policy_reject_forbidden();
    test_command_exec_completion_post_false_converges();
    test_command_exec_does_not_block_other_connections();
    test_disconnect_during_execution_no_crash();
    test_server_stop_during_execution_no_crash();
    return 0;
}
