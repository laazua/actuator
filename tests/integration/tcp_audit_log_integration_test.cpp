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
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

class CaptureLogger : public actuator::log::Logger {
public:
    void log(actuator::log::LogLevel level, std::string_view message) override {
        std::lock_guard<std::mutex> lock(mu_);
        entries_.emplace_back(level, std::string(message));
    }
    [[nodiscard]] bool contains(std::string_view needle) const {
        std::lock_guard<std::mutex> lock(mu_);
        for (const auto& [_, msg] : entries_) if (msg.find(needle) != std::string::npos) return true;
        return false;
    }
    [[nodiscard]] bool contains_all(const std::vector<std::string_view>& needles) const {
        std::lock_guard<std::mutex> lock(mu_);
        for (const auto& [_, msg] : entries_) {
            bool all = true;
            for (auto n : needles) if (msg.find(n) == std::string::npos) { all = false; break; }
            if (all) return true;
        }
        return false;
    }
    [[nodiscard]] std::vector<std::string> snapshot() const {
        std::lock_guard<std::mutex> lock(mu_);
        std::vector<std::string> out;
        for (const auto& [_, m] : entries_) out.push_back(m);
        return out;
    }

private:
    mutable std::mutex mu_;
    std::vector<std::pair<actuator::log::LogLevel, std::string>> entries_;
};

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

std::vector<std::byte> recv_some(int fd, size_t max_bytes = 8192, int timeout_ms = 300) {
    set_recv_timeout(fd, timeout_ms);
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

struct Resp { bool ok=false; std::string id, code; };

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

void assert_no_sensitive(const std::vector<std::string>& logs) {
    const std::vector<std::string> forbidden = {" payload=", " auth=", " credential=", " args=",
                                                " stdout=", " stderr=", " data_b64="};
    for (const auto& m : logs) {
        for (const auto& k : forbidden) {
            assert(m.find(k) == std::string::npos);
        }
        assert(m.find("SECRET_CRED") == std::string::npos);
        assert(m.find("SECRET_ARG") == std::string::npos);
        assert(m.find("SECRET_B64") == std::string::npos);
        assert(m.find("/tmp/secret/path") == std::string::npos);
    }
}

void run_server(actuator::net::TcpServer& s, std::atomic<bool>& running) {
    running.store(true);
    while (running.load()) {
        auto st = s.poll(20);
        if (!st.ok() || !s.running()) break;
    }
    running.store(false);
}

void test_full_audit_path() {
    auto capture = std::make_shared<CaptureLogger>();

    std::filesystem::path upload_root = std::filesystem::temp_directory_path() / "actuator_audit_upload";
    std::error_code ec;
    std::filesystem::remove_all(upload_root, ec);
    std::filesystem::create_directories(upload_root, ec);
    const std::string upload_root_real = std::filesystem::weakly_canonical(upload_root).string();

    actuator::net::TcpServerConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    cfg.logger = capture;

    // Src production integration path: ConnectionHandler wires FrameDecoder/ProtocolCodec/Auth/Dispatch
    // and sets audit logger on FrameDecoder/ProtocolCodec.
    auto deps = std::make_shared<actuator::dispatch::ConnectionHandlerDeps>();
    actuator::dispatch::ConnectionHandlerConfig hcfg;
    hcfg.auth_user = "admin";
    hcfg.auth_credential = "SECRET_CRED";
    hcfg.logger = capture.get();
    auto handler = actuator::dispatch::ConnectionHandler::Create(hcfg, deps);
    assert(handler.has_value());

    actuator::net::TcpServer real_server(cfg, handler->MakeCallbacks());

    actuator::command::CommandExecutor exec(actuator::command::CommandExecConfig{}, capture.get());
    actuator::protocol::ProtocolCodec shared_codec;
    actuator::command::CommandExecConfig cmd_cfg;
    cmd_cfg.allowed_commands = {"/bin/echo"};
    auto cmd_disp = std::make_unique<actuator::command::CommandDispatcher>(real_server, exec, shared_codec, cmd_cfg, capture.get());

    actuator::upload::UploadExecutor up_exec;
    actuator::upload::UploadConfig up_cfg;
    auto up_disp = std::make_unique<actuator::upload::UploadDispatcher>(real_server, up_exec, shared_codec, up_cfg, upload_root_real, capture.get());

    deps->command_dispatcher = cmd_disp.get();
    deps->upload_dispatcher = up_disp.get();

    assert(real_server.start().ok());
    std::atomic<bool> running{false};
    std::thread th([&] { run_server(real_server, running); });
    assert(wait_until([&] { return running.load(); }));

    int fd = connect_to(real_server.local_port());

    // frame_decode error (src path via ConnectionHandler->FrameDecoder)
    std::vector<std::byte> bad_frame = {std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF}};
    (void)send_all(fd, std::span<const std::byte>(bad_frame.data(), bad_frame.size()));
    // real_server closes on decode error; reconnect for further tests
    assert(wait_until([&] { return capture->contains("stage=frame_decode"); }, 3000));
    ::close(fd);

    fd = connect_to(real_server.local_port());
    // protocol parse error (src path via ConnectionHandler->ProtocolCodec)
    send_frame(fd, "{bad json");
    auto r_bad = recv_one(fd);
    assert(!r_bad.ok);
    assert(wait_until([&] { return capture->contains("stage=protocol_parse"); }, 3000));

    // auth.login fail
    auto r_auth_fail = req_resp(fd, R"({"v":1,"id":"a1","type":"auth.login","payload":{"username":"admin","credential":"wrong"}})");
    assert(!r_auth_fail.ok);
    assert(r_auth_fail.code == "UNAUTHORIZED");

    // auth.login success
    auto r_auth_ok = req_resp(fd, R"({"v":1,"id":"a2","type":"auth.login","payload":{"username":"admin","credential":"SECRET_CRED"}})");
    assert(r_auth_ok.ok);
    assert(r_auth_ok.code == "OK");

    // command.exec key path
    auto r_cmd = req_resp(fd, R"({"v":1,"id":"c1","type":"command.exec","payload":{"command":"/bin/echo","args":["hello","SECRET_ARG"]}})", 8000);
    // may be OK or BUSY depending on environment, but dispatch path should log
    (void)r_cmd;

    // file.upload key path (small invalid base64 to exercise reject path with request_id; avoids complex upload setup)
    auto r_up = req_resp(fd, R"({"v":1,"id":"u1","type":"file.upload","payload":{"upload_id":"up1","path":"a.txt","offset":0,"total_size":4,"data_b64":"!!!!","eof":true}})");
    assert(!r_up.ok);

    ::close(fd);
    real_server.stop();
    th.join();
    exec.stop();
    up_exec.stop();

    assert(wait_until([&] { return capture->contains("event=listen"); }, 2000));
    assert(capture->contains("event=accept"));
    assert(capture->contains("event=close"));

    // frame/protocol src-path audit logs
    assert(capture->contains_all({"event=protocol_error", "result=error", "stage=frame_decode", "request_id=<unknown>", "conn_id="}));
    assert(capture->contains_all({"event=protocol_error", "result=error", "stage=protocol_parse", "conn_id="}));

    // auth logs have request_id
    bool auth_has_req = false;
    bool auth_reject_has_req = false;
    for (const auto& m : capture->snapshot()) {
        if (m.find("event=auth_login") != std::string::npos && m.find("request_id=a2") != std::string::npos) auth_has_req = true;
        if ((m.find("event=auth_login") != std::string::npos || m.find("event=auth_reject") != std::string::npos) &&
            m.find("request_id=a1") != std::string::npos) auth_reject_has_req = true;
    }
    assert(auth_has_req);
    assert(auth_reject_has_req);

    // command logs have request_id
    bool cmd_has_req = false;
    for (const auto& m : capture->snapshot()) {
        if (m.find("command_exec") != std::string::npos && m.find("request_id=c1") != std::string::npos) cmd_has_req = true;
    }
    assert(cmd_has_req);

    // upload logs have request_id
    bool up_has_req = false;
    for (const auto& m : capture->snapshot()) {
        if (m.find("file_upload") != std::string::npos && m.find("request_id=u1") != std::string::npos) up_has_req = true;
    }
    assert(up_has_req);

    assert_no_sensitive(capture->snapshot());
    std::filesystem::remove_all(upload_root, ec);
}

}  // namespace

int main() {
    test_full_audit_path();
    return 0;
}
