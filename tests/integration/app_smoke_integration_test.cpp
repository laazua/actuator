#include "app/app_config.hpp"
#include "command/command_dispatcher.hpp"
#include "command/command_executor.hpp"
#include "dispatch/connection_handler.hpp"
#include "log/stderr_logger.hpp"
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
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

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

std::vector<std::byte> recv_some(int fd, size_t max_bytes = 8192, int timeout_ms = 300) {
    timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    std::vector<std::byte> out(max_bytes);
    ssize_t n = ::recv(fd, out.data(), max_bytes, 0);
    if (n <= 0) { out.clear(); return out; }
    out.resize(static_cast<size_t>(n));
    return out;
}

std::vector<std::byte> to_bytes(std::string_view s) {
    std::vector<std::byte> out(s.size());
    for (size_t i = 0; i < s.size(); ++i) out[i] = static_cast<std::byte>(static_cast<unsigned char>(s[i]));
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

struct SmokeServer {
    std::filesystem::path upload_root;
    std::shared_ptr<actuator::log::StderrLogger> logger;
    std::shared_ptr<actuator::dispatch::ConnectionHandlerDeps> deps;
    std::optional<actuator::dispatch::ConnectionHandler> handler;
    std::unique_ptr<actuator::net::TcpServer> server;
    std::unique_ptr<actuator::command::CommandExecutor> cmd_exec;
    std::unique_ptr<actuator::upload::UploadExecutor> up_exec;
    std::unique_ptr<actuator::command::CommandDispatcher> cmd_disp;
    std::unique_ptr<actuator::upload::UploadDispatcher> up_disp;
    actuator::protocol::ProtocolCodec codec;
    std::atomic<bool> running{false};
    std::thread th;

    SmokeServer() {
        const auto base = std::filesystem::temp_directory_path() / "actuator_smoke";
        std::error_code ec;
        std::filesystem::create_directories(base, ec);
        auto ts = std::chrono::duration_cast<std::chrono::milliseconds>(
                      std::chrono::system_clock::now().time_since_epoch())
                      .count();
        upload_root = base / ("smoke_" + std::to_string(::getpid()) + "_" + std::to_string(ts));
        std::filesystem::remove_all(upload_root, ec);
        std::filesystem::create_directories(upload_root, ec);
        const std::string upload_root_real = std::filesystem::weakly_canonical(upload_root).string();

        logger = std::make_shared<actuator::log::StderrLogger>();
        deps = std::make_shared<actuator::dispatch::ConnectionHandlerDeps>();

        actuator::dispatch::ConnectionHandlerConfig hcfg;
        hcfg.auth_user = "admin";
        hcfg.auth_credential = "s3cret";
        hcfg.logger = logger.get();
        handler = actuator::dispatch::ConnectionHandler::Create(hcfg, deps);
        assert(handler.has_value());

        actuator::net::TcpServerConfig scfg;
        scfg.bind_address = "127.0.0.1";
        scfg.port = 0;
        scfg.logger = logger;
        server = std::make_unique<actuator::net::TcpServer>(scfg, handler->MakeCallbacks());

        actuator::command::CommandExecConfig cmd_cfg;
        cmd_cfg.allowed_commands = {"/bin/echo"};
        cmd_cfg.default_timeout_ms = 5000;
        cmd_exec = std::make_unique<actuator::command::CommandExecutor>(cmd_cfg, logger.get());

        actuator::upload::UploadConfig up_cfg;
        up_cfg.upload_root = upload_root;
        up_exec = std::make_unique<actuator::upload::UploadExecutor>(up_cfg, logger.get());
        up_exec->start();

        cmd_disp = std::make_unique<actuator::command::CommandDispatcher>(*server, *cmd_exec, codec, cmd_cfg, logger.get());
        up_disp = std::make_unique<actuator::upload::UploadDispatcher>(*server, *up_exec, codec, up_cfg, upload_root_real, logger.get());

        deps->command_dispatcher = cmd_disp.get();
        deps->upload_dispatcher = up_disp.get();

        assert(server->start().ok());
        th = std::thread([this] { run_server(*server, running); });
        assert(wait_until([this] { return running.load(); }));
    }

    uint16_t port() const { return server->local_port(); }

    ~SmokeServer() {
        if (server) server->stop();
        if (th.joinable()) th.join();
        if (cmd_exec) cmd_exec->stop();
        if (up_exec) up_exec->stop();
        deps->command_dispatcher = nullptr;
        deps->upload_dispatcher = nullptr;
        std::error_code ec;
        std::filesystem::remove_all(upload_root, ec);
    }
};

void smoke_auth_command_upload() {
    SmokeServer s;
    int fd = connect_to(s.port());
    auto login = req_resp(fd, R"({"v":1,"id":"1","type":"auth.login","payload":{"username":"admin","credential":"s3cret"}})");
    assert(login.ok);
    assert(login.code == "OK");

    auto cmd = req_resp(fd, R"({"v":1,"id":"2","type":"command.exec","payload":{"command":"/bin/echo","args":["hello"]}})", 8000);
    assert(cmd.ok);
    assert(cmd.code == "OK");
    assert(cmd.data.value("stdout", std::string{}).find("hello") != std::string::npos);

    // small upload: 4 bytes "data"
    const std::string b64 = "ZGF0YQ=="; // "data"
    std::string up = std::string("{\"v\":1,\"id\":\"3\",\"type\":\"file.upload\",\"payload\":{\"upload_id\":\"u1\",\"path\":\"hello.txt\",\"offset\":0,\"eof\":true,\"total_size\":4,\"data_b64\":\"") + b64 + "\"}}";
    auto up_resp = req_resp(fd, up, 8000);
    assert(up_resp.ok);
    assert(up_resp.code == "OK");

    ::close(fd);

    auto out = s.upload_root / "hello.txt";
    assert(std::filesystem::exists(out));
}

void smoke_reject_unauthenticated() {
    SmokeServer s;
    int fd = connect_to(s.port());
    auto cmd = req_resp(fd, R"({"v":1,"id":"1","type":"command.exec","payload":{"command":"/bin/echo","args":["x"]}})");
    assert(!cmd.ok);
    assert(cmd.code == "UNAUTHORIZED");
    ::close(fd);
}

void smoke_invalid_config_fails_fast() {
    // missing credential
    const char* argv1[] = {"actuator", "--port", "1", "--auth-user", "u", "--upload-root", "/tmp"};
    auto r = actuator::app::ParseArgs(7, const_cast<char* const*>(argv1));
    assert(!r.ok);
    assert(r.error.field == "auth_credential");

    // upload root not exist
    const char* argv2[] = {"actuator", "--port", "1", "--auth-user", "u", "--auth-credential", "c", "--upload-root", "/no/such/dir/actuator_test"};
    auto r2 = actuator::app::ParseArgs(9, const_cast<char* const*>(argv2));
    assert(!r2.ok);
    assert(r2.error.field == "upload_root");
}

void smoke_auth_command_upload();
void smoke_reject_unauthenticated();
void smoke_invalid_config_fails_fast();

int main() {
    smoke_auth_command_upload();
    smoke_reject_unauthenticated();
    smoke_invalid_config_fails_fast();
    std::fprintf(stderr, "app_smoke_integration_test: OK\n");
    return 0;
}
