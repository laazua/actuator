#include "command/command_dispatcher.hpp"
#include "command/command_executor.hpp"
#include "dispatch/connection_handler.hpp"
#include "net/tcp_server.hpp"
#include "protocol/frame_codec.hpp"
#include "protocol/protocol_codec.hpp"
#include "upload/upload_dispatcher.hpp"
#include "upload/upload_executor.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

bool wait_until(const std::function<bool()>& pred, int timeout_ms = 5000) {
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    while (Clock::now() < deadline) {
        if (pred()) return true;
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
    int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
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
        ssize_t n = ::send(fd, reinterpret_cast<const char*>(data.data()) + sent, data.size() - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

std::vector<std::byte> recv_some(int fd, size_t max_bytes = 8192, int timeout_ms = 300) {
    set_recv_timeout(fd, timeout_ms);
    std::vector<std::byte> out(max_bytes);
    ssize_t n = ::recv(fd, out.data(), max_bytes, 0);
    if (n <= 0) {
        out.clear();
        return out;
    }
    out.resize(static_cast<size_t>(n));
    return out;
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

struct Resp {
    bool ok = false;
    std::string id;
    std::string code;
    std::string msg;
    nlohmann::json data = nlohmann::json::object();
};

Resp parse_resp(const std::vector<std::byte>& body) {
    auto j = nlohmann::json::parse(to_string_bytes(body));
    Resp r;
    r.ok = j.value("ok", false);
    r.id = j.value("id", std::string{});
    r.code = j.value("code", std::string{});
    r.msg = j.value("msg", std::string{});
    if (j.contains("data") && j["data"].is_object()) r.data = j["data"];
    return r;
}

void send_frame(int fd, std::string_view req_json) {
    auto frame = encode_frame(req_json);
    assert(send_all(fd, std::span<const std::byte>(frame.data(), frame.size())));
}

Resp recv_one(int fd, int timeout_ms = 5000) {
    actuator::protocol::FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    bool got = wait_until([&] {
        auto chunk = recv_some(fd, 8192, 200);
        if (!chunk.empty()) {
            auto st = dec.push(std::span<const std::byte>(chunk.data(), chunk.size()), frames);
            assert(st.ok());
        }
        return !frames.empty();
    }, timeout_ms);
    assert(got);
    return parse_resp(frames[0]);
}

Resp req_resp(int fd, std::string_view req_json, int timeout_ms = 5000) {
    send_frame(fd, req_json);
    return recv_one(fd, timeout_ms);
}

void run_server(actuator::net::TcpServer& s, std::atomic<bool>& running) {
    running.store(true);
    while (running.load()) {
        auto st = s.poll(20);
        if (!st.ok() || !s.running()) break;
    }
    running.store(false);
}

struct TestServer {
    std::filesystem::path upload_root;
    std::unique_ptr<actuator::command::CommandExecutor> cmd_exec;
    std::unique_ptr<actuator::upload::UploadExecutor> up_exec;
    std::unique_ptr<actuator::command::CommandDispatcher> cmd_disp;
    std::unique_ptr<actuator::upload::UploadDispatcher> up_disp;
    std::shared_ptr<actuator::dispatch::ConnectionHandlerDeps> deps;
    std::optional<actuator::dispatch::ConnectionHandler> handler;
    std::unique_ptr<actuator::net::TcpServer> server;
    std::atomic<bool> running{false};
    std::thread th;

    TestServer() {
        const auto base = std::filesystem::current_path() / ".." / "regression_tmp";
        std::error_code ec;
        std::filesystem::create_directories(base, ec);
        auto ts = std::chrono::duration_cast<std::chrono::milliseconds>(
                      std::chrono::system_clock::now().time_since_epoch())
                      .count();
        upload_root = base / ("core_e2e_" + std::to_string(::getpid()) + "_" + std::to_string(ts));
        std::filesystem::remove_all(upload_root, ec);
        std::filesystem::create_directories(upload_root, ec);
        const std::string upload_root_real = std::filesystem::weakly_canonical(upload_root).string();

        actuator::net::TcpServerConfig cfg;
        cfg.bind_address = "127.0.0.1";
        cfg.port = 0;

        deps = std::make_shared<actuator::dispatch::ConnectionHandlerDeps>();
        actuator::dispatch::ConnectionHandlerConfig hcfg;
        hcfg.auth_user = "admin";
        hcfg.auth_credential = "s3cret";
        handler = actuator::dispatch::ConnectionHandler::Create(hcfg, deps);
        assert(handler.has_value());

        server = std::make_unique<actuator::net::TcpServer>(cfg, handler->MakeCallbacks());

        actuator::command::CommandExecConfig cmd_cfg;
        cmd_cfg.allowed_commands = {"/bin/echo"};
        cmd_cfg.default_timeout_ms = 5000;
        cmd_exec = std::make_unique<actuator::command::CommandExecutor>(cmd_cfg);
        actuator::protocol::ProtocolCodec shared_codec;
        cmd_disp = std::make_unique<actuator::command::CommandDispatcher>(*server, *cmd_exec, shared_codec, cmd_cfg);

        actuator::upload::UploadConfig up_cfg;
        up_cfg.upload_root = upload_root;
        up_cfg.max_file_size = 1024 * 1024;
        up_cfg.max_chunk_bytes = 64 * 1024;
        up_exec = std::make_unique<actuator::upload::UploadExecutor>(up_cfg);
        up_exec->start();
        up_disp = std::make_unique<actuator::upload::UploadDispatcher>(*server, *up_exec, shared_codec, up_cfg, upload_root_real);

        deps->command_dispatcher = cmd_disp.get();
        deps->upload_dispatcher = up_disp.get();

        assert(server->start().ok());
        th = std::thread([this] { run_server(*server, running); });
        assert(wait_until([this] { return running.load(); }));
    }

    uint16_t port() const { return server->local_port(); }

    void stop() {
        if (server && server->running()) server->stop();
        if (th.joinable()) th.join();
        if (cmd_exec) cmd_exec->stop();
        if (up_exec) up_exec->stop();
    }

    ~TestServer() {
        stop();
        std::error_code ec;
        std::filesystem::remove_all(upload_root, ec);
    }
};

void login(int fd) {
    auto r = req_resp(fd, R"({"v":1,"id":"login","type":"auth.login","payload":{"username":"admin","credential":"s3cret"}})");
    assert(r.ok);
    assert(r.code == "OK");
}

// S1: 合法帧 + 非法 JSON -> INVALID_JSON
void s1_protocol_reject(TestServer& ts) {
    int fd = connect_to(ts.port());
    auto r = req_resp(fd, "{bad json");
    assert(!r.ok);
    assert(r.code == "INVALID_JSON");
    ::close(fd);
}

// S2: 未认证 command.exec -> UNAUTHORIZED
void s2_unauth_reject(TestServer& ts) {
    int fd = connect_to(ts.port());
    auto r = req_resp(fd, R"({"v":1,"id":"s2","type":"command.exec","payload":{"command":"/bin/echo","args":["-n","x"]}})");
    assert(!r.ok);
    assert(r.code == "UNAUTHORIZED");
    assert(to_string_bytes(encode_frame("x")).find("s3cret") == std::string::npos); // sanity: no credential in test wire helper
    ::close(fd);
}

// S3: auth.login 错误凭据/成功
void s3_auth_fail_then_success(TestServer& ts) {
    int fd = connect_to(ts.port());
    auto bad = req_resp(fd, R"({"v":1,"id":"s3a","type":"auth.login","payload":{"username":"admin","credential":"wrong"}})");
    assert(!bad.ok);
    assert(bad.code == "UNAUTHORIZED");
    assert(bad.msg.find("s3cret") == std::string::npos);
    assert(bad.msg.find("wrong") == std::string::npos);

    auto ok = req_resp(fd, R"({"v":1,"id":"s3b","type":"auth.login","payload":{"username":"admin","credential":"s3cret"}})");
    assert(ok.ok);
    assert(ok.code == "OK");
    assert(ok.data.value("authenticated", false) == true);
    ::close(fd);
}

// S4: 已认证 command.exec 成功
void s4_command_exec_success(TestServer& ts) {
    int fd = connect_to(ts.port());
    login(fd);
    auto r = req_resp(fd, R"({"v":1,"id":"s4","type":"command.exec","payload":{"command":"/bin/echo","args":["-n","ok"]}})", 8000);
    assert(r.ok);
    assert(r.code == "OK");
    assert(r.data.value("exit_code", -1) == 0);
    assert(r.data.value("stdout", std::string{}) == "ok");
    assert(r.data.value("timed_out", true) == false);
    ::close(fd);
}

// S5: 已认证但不在 allowlist -> FORBIDDEN
void s5_command_forbidden(TestServer& ts) {
    int fd = connect_to(ts.port());
    login(fd);
    auto r = req_resp(fd, R"({"v":1,"id":"s5","type":"command.exec","payload":{"command":"/bin/true","args":[]}})");
    assert(!r.ok);
    assert(r.code == "FORBIDDEN");
    ::close(fd);
}

// S6: 已认证 file.upload 成功提交
void s6_upload_success(TestServer& ts) {
    int fd = connect_to(ts.port());
    login(fd);
    auto r = req_resp(fd, R"({"v":1,"id":"s6","type":"file.upload","payload":{"upload_id":"up1","path":"hello.txt","offset":0,"total_size":5,"data_b64":"aGVsbG8=","eof":true}})", 8000);
    assert(r.ok);
    assert(r.code == "OK");
    assert(r.data.value("committed", false) == true);

    std::ifstream in(ts.upload_root / "hello.txt", std::ios::binary);
    assert(in.good());
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    assert(content == "hello");
    ::close(fd);
}

// S7: 上传拒绝路径 -> INVALID_REQUEST，无越界写入
void s7_upload_reject(TestServer& ts) {
    int fd = connect_to(ts.port());
    login(fd);

    auto trav = req_resp(fd, R"({"v":1,"id":"s7a","type":"file.upload","payload":{"upload_id":"up-bad1","path":"../escape.txt","offset":0,"total_size":1,"data_b64":"YQ==","eof":true}})");
    assert(!trav.ok);
    assert(trav.code == "INVALID_REQUEST");

    auto badb64 = req_resp(fd, R"({"v":1,"id":"s7b","type":"file.upload","payload":{"upload_id":"up-bad2","path":"x.txt","offset":0,"total_size":1,"data_b64":"!!!","eof":true}})");
    assert(!badb64.ok);
    assert(badb64.code == "INVALID_REQUEST");

    std::error_code ec;
    assert(!std::filesystem::exists(ts.upload_root / "../escape.txt", ec));
    assert(!std::filesystem::exists(ts.upload_root / "x.txt", ec));
    ::close(fd);
}

}  // namespace

int main() {
    TestServer ts;

    s1_protocol_reject(ts);
    s2_unauth_reject(ts);
    s3_auth_fail_then_success(ts);
    s4_command_exec_success(ts);
    s5_command_forbidden(ts);
    s6_upload_success(ts);
    s7_upload_reject(ts);

    ts.stop();
    return 0;
}
