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
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cassert>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <csignal>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using Clock = std::chrono::steady_clock;

namespace {

class CaptureLogger : public actuator::log::Logger {
public:
    void log(actuator::log::LogLevel level, std::string_view message) override {
        std::lock_guard<std::mutex> lk(mu_);
        entries_.push_back({level, std::string(message)});
    }
    bool contains(std::string_view needle) const {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& e : entries_) {
            if (e.message.find(needle) != std::string::npos) return true;
        }
        return false;
    }
    std::vector<std::string> messages() const {
        std::lock_guard<std::mutex> lk(mu_);
        std::vector<std::string> out;
        for (const auto& e : entries_) out.push_back(e.message);
        return out;
    }

private:
    struct Entry {
        actuator::log::LogLevel level;
        std::string message;
    };
    mutable std::mutex mu_;
    std::vector<Entry> entries_;
};

std::filesystem::path src_dir() {
#ifdef ACTUATOR_SOURCE_DIR
    return std::filesystem::path(ACTUATOR_SOURCE_DIR);
#else
    return std::filesystem::current_path();
#endif
}

std::filesystem::path fixture(const std::string& name) {
    return src_dir() / "tests" / "fixtures" / "tls" / name;
}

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
    timeval tv{};
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return fd;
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

struct TlsClient {
    SSL_CTX* ctx = nullptr;
    SSL* ssl = nullptr;
    int fd = -1;
    bool handshake_ok = false;
    int handshake_ret = -1;
    ~TlsClient() {
        if (ssl) {
            if (handshake_ok) {
                SSL_shutdown(ssl);
            }
            SSL_free(ssl);
        }
        if (ctx) SSL_CTX_free(ctx);
        if (fd >= 0) ::close(fd);
    }
};

TlsClient connect_tls(uint16_t port,
                      const std::filesystem::path& client_cert = {},
                      const std::filesystem::path& client_key = {},
                      bool expect_success = true) {
    TlsClient c;
    c.fd = connect_to(port);
    c.ctx = SSL_CTX_new(TLS_client_method());
    assert(c.ctx != nullptr);
    SSL_CTX_set_min_proto_version(c.ctx, TLS1_2_VERSION);
    SSL_CTX_set_verify(c.ctx, SSL_VERIFY_NONE, nullptr);
    if (!client_cert.empty()) {
        assert(SSL_CTX_use_certificate_file(c.ctx, client_cert.string().c_str(), SSL_FILETYPE_PEM) == 1);
        assert(SSL_CTX_use_PrivateKey_file(c.ctx, client_key.string().c_str(), SSL_FILETYPE_PEM) == 1);
    }
    c.ssl = SSL_new(c.ctx);
    assert(c.ssl != nullptr);
    SSL_set_fd(c.ssl, c.fd);
    int r = SSL_connect(c.ssl);
    c.handshake_ret = r;
    c.handshake_ok = (r == 1);
    if (r != 1) {
        ERR_clear_error();
    }
    if (expect_success) {
        assert(r == 1);
    }
    return c;
}

bool ssl_send_all(SSL* ssl, const std::byte* data, size_t len) {
    size_t off = 0;
    while (off < len) {
        int n = SSL_write(ssl, data + off, static_cast<int>(len - off));
        if (n > 0) {
            off += static_cast<size_t>(n);
            continue;
        }
        ERR_clear_error();
        return false;
    }
    return true;
}

std::vector<std::byte> ssl_recv_some(SSL* ssl) {
    std::vector<std::byte> buf(8192);
    int n = SSL_read(ssl, buf.data(), static_cast<int>(buf.size()));
    if (n <= 0) {
        ERR_clear_error();
        buf.clear();
        return buf;
    }
    buf.resize(static_cast<size_t>(n));
    return buf;
}

void send_frame(TlsClient& c, std::string_view req_json) {
    auto frame = encode_frame(req_json);
    assert(ssl_send_all(c.ssl, frame.data(), frame.size()));
}

Resp recv_one(TlsClient& c, int timeout_ms = 5000) {
    actuator::protocol::FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    bool got = wait_until([&] {
        auto chunk = ssl_recv_some(c.ssl);
        if (!chunk.empty()) {
            auto st = dec.push(std::span<const std::byte>(chunk.data(), chunk.size()), frames);
            assert(st.ok());
        }
        return !frames.empty();
    }, timeout_ms);
    assert(got);
    return parse_resp(frames[0]);
}

Resp req_resp(TlsClient& c, std::string_view req_json, int timeout_ms = 5000) {
    send_frame(c, req_json);
    return recv_one(c, timeout_ms);
}

void run_server(actuator::net::TcpServer& s, std::atomic<bool>& running) {
    running.store(true);
    while (running.load()) {
        auto st = s.poll(20);
        if (!st.ok() || !s.running()) break;
    }
    running.store(false);
}

struct MtlsServerOptions {
    bool enable_tls = true;
    bool require_client_cert = false;
    bool password_auth_enabled = true;
    std::string auth_user = "admin";
    std::string auth_credential = "s3cret";
    actuator::log::Logger* capture_logger = nullptr;
};

struct MtlsServer {
    std::filesystem::path upload_root;
    std::shared_ptr<actuator::log::StderrLogger> stderr_logger;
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
    actuator::log::Logger* active_logger = nullptr;

    explicit MtlsServer(MtlsServerOptions opt = {}) {
        const auto base = std::filesystem::temp_directory_path() / "actuator_mtls_it";
        std::error_code ec;
        std::filesystem::create_directories(base, ec);
        auto ts = std::chrono::duration_cast<std::chrono::milliseconds>(
                      std::chrono::system_clock::now().time_since_epoch())
                      .count();
        upload_root = base / ("it_" + std::to_string(::getpid()) + "_" + std::to_string(ts));
        std::filesystem::remove_all(upload_root, ec);
        std::filesystem::create_directories(upload_root, ec);
        const std::string upload_root_real = std::filesystem::weakly_canonical(upload_root).string();

        stderr_logger = std::make_shared<actuator::log::StderrLogger>();
        active_logger = opt.capture_logger ? opt.capture_logger
                                          : static_cast<actuator::log::Logger*>(stderr_logger.get());
        deps = std::make_shared<actuator::dispatch::ConnectionHandlerDeps>();

        actuator::dispatch::ConnectionHandlerConfig hcfg;
        hcfg.auth_user = opt.auth_user;
        hcfg.auth_credential = opt.auth_credential;
        hcfg.password_auth_enabled = opt.password_auth_enabled;
        hcfg.logger = active_logger;
        handler = actuator::dispatch::ConnectionHandler::Create(hcfg, deps);
        assert(handler.has_value());

        actuator::net::TcpServerConfig scfg;
        scfg.bind_address = "127.0.0.1";
        scfg.port = 0;
        scfg.logger = opt.capture_logger ? std::shared_ptr<actuator::log::Logger>(std::shared_ptr<void>{}, opt.capture_logger)
                                         : std::static_pointer_cast<actuator::log::Logger>(stderr_logger);
        if (opt.enable_tls) {
            scfg.tls.enabled = true;
            scfg.tls.cert_file = fixture("server.crt").string();
            scfg.tls.key_file = fixture("server.key").string();
            if (opt.require_client_cert) {
                scfg.tls.ca_file = fixture("ca.crt").string();
                scfg.tls.client_auth = actuator::net::TlsClientAuthMode::Required;
            }
        }
        server = std::make_unique<actuator::net::TcpServer>(scfg, handler->MakeCallbacks());

        actuator::command::CommandExecConfig cmd_cfg;
        cmd_cfg.allowed_commands = {"/bin/echo"};
        cmd_cfg.default_timeout_ms = 5000;
        cmd_exec = std::make_unique<actuator::command::CommandExecutor>(cmd_cfg, active_logger);

        actuator::upload::UploadConfig up_cfg;
        up_cfg.upload_root = upload_root;
        up_exec = std::make_unique<actuator::upload::UploadExecutor>(up_cfg, active_logger);
        up_exec->start();

        cmd_disp = std::make_unique<actuator::command::CommandDispatcher>(*server, *cmd_exec, codec, cmd_cfg, active_logger);
        up_disp = std::make_unique<actuator::upload::UploadDispatcher>(*server, *up_exec, codec, up_cfg, upload_root_real, active_logger);
        deps->command_dispatcher = cmd_disp.get();
        deps->upload_dispatcher = up_disp.get();

        assert(server->start().ok());
        th = std::thread([this] { run_server(*server, running); });
        assert(wait_until([this] { return running.load(); }));
    }

    uint16_t port() const { return server->local_port(); }

    ~MtlsServer() {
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

void test_mtls_required_valid_client_cert_skips_auth_login() {
    MtlsServerOptions opt;
    opt.enable_tls = true;
    opt.require_client_cert = true;
    opt.capture_logger = nullptr;
    MtlsServer s(opt);
    auto c = connect_tls(s.port(), fixture("client.crt"), fixture("client.key"));
    auto cmd = req_resp(c, R"({"v":1,"id":"1","type":"command.exec","payload":{"command":"/bin/echo","args":["hello"]}})", 8000);
    assert(cmd.ok);
    assert(cmd.code == "OK");
    assert(cmd.data.value("stdout", std::string{}).find("hello") != std::string::npos);
}

void test_mtls_required_missing_client_cert_fails() {
    CaptureLogger cap;
    MtlsServerOptions opt;
    opt.enable_tls = true;
    opt.require_client_cert = true;
    opt.capture_logger = &cap;
    MtlsServer s(opt);

    auto c = connect_tls(s.port(), {}, {}, false);
    // Server must reject. TLS1.3 clients may observe local handshake completion before
    // receiving the server fatal alert; accept either client-side failure or server-side close.
    if (c.handshake_ok) {
        // Drive TLS to receive alert/close.
        char b[64];
        (void)SSL_read(c.ssl, b, sizeof(b));
        ERR_clear_error();
    }

    bool closed_or_error = wait_until([&] {
        char b[64];
        ssize_t r = ::recv(c.fd, b, sizeof(b), MSG_DONTWAIT);
        if (r == 0) return true;
        if (r > 0) return false; // drain alert bytes
        if (errno == EAGAIN || errno == EWOULDBLOCK) return false;
        return true;
    }, 3000);
    assert(closed_or_error);
    assert(!c.handshake_ok || closed_or_error);
    assert(wait_until([&] {
        return cap.contains("TLS_CLIENT_AUTH_FAILED") || cap.contains("TLS_HANDSHAKE_FAILED");
    }, 3000));
    assert(!cap.contains("BEGIN CERTIFICATE"));
}

void test_mtls_required_untrusted_client_cert_fails() {
    CaptureLogger cap;
    MtlsServerOptions opt;
    opt.enable_tls = true;
    opt.require_client_cert = true;
    opt.capture_logger = &cap;
    MtlsServer s(opt);

    auto c = connect_tls(s.port(), fixture("client_untrusted.crt"), fixture("client_untrusted.key"), false);
    if (c.handshake_ok) {
        char b[64];
        (void)SSL_read(c.ssl, b, sizeof(b));
        ERR_clear_error();
    }

    bool closed_or_error = wait_until([&] {
        char b[64];
        ssize_t r = ::recv(c.fd, b, sizeof(b), MSG_DONTWAIT);
        if (r == 0) return true;
        if (r > 0) return false;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return false;
        return true;
    }, 3000);
    assert(closed_or_error);
    assert(!c.handshake_ok || closed_or_error);
    assert(wait_until([&] {
        return cap.contains("TLS_CLIENT_AUTH_FAILED") || cap.contains("TLS_HANDSHAKE_FAILED");
    }, 3000));
    assert(!cap.contains("BEGIN CERTIFICATE"));
}

void test_mtls_required_valid_cert_then_auth_login_compatible() {
    MtlsServerOptions opt;
    opt.enable_tls = true;
    opt.require_client_cert = true;
    opt.capture_logger = nullptr;
    MtlsServer s(opt);
    auto c = connect_tls(s.port(), fixture("client.crt"), fixture("client.key"));
    auto ok_login = req_resp(c, R"({"v":1,"id":"1","type":"auth.login","payload":{"username":"admin","credential":"s3cret"}})");
    assert(ok_login.ok);
    auto bad_login = req_resp(c, R"({"v":1,"id":"2","type":"auth.login","payload":{"username":"admin","credential":"wrong"}})");
    assert(!bad_login.ok);
    assert(bad_login.code == "UNAUTHORIZED");
    auto cmd = req_resp(c, R"({"v":1,"id":"3","type":"command.exec","payload":{"command":"/bin/echo","args":["still-ok"]}})", 8000);
    assert(cmd.ok);
    assert(cmd.data.value("stdout", std::string{}).find("still-ok") != std::string::npos);
}

void test_mtls_off_password_auth_still_works() {
    MtlsServerOptions opt;
    opt.enable_tls = true;
    opt.require_client_cert = false;
    opt.capture_logger = nullptr;
    MtlsServer s(opt);
    auto c = connect_tls(s.port());
    auto cmd1 = req_resp(c, R"({"v":1,"id":"1","type":"command.exec","payload":{"command":"/bin/echo","args":["x"]}})");
    assert(!cmd1.ok);
    assert(cmd1.code == "UNAUTHORIZED");
    auto login = req_resp(c, R"({"v":1,"id":"2","type":"auth.login","payload":{"username":"admin","credential":"s3cret"}})");
    assert(login.ok);
    auto cmd2 = req_resp(c, R"({"v":1,"id":"3","type":"command.exec","payload":{"command":"/bin/echo","args":["ok"]}})", 8000);
    assert(cmd2.ok);
}

void test_plaintext_mode_unchanged_when_tls_unconfigured() {
    MtlsServerOptions opt;
    opt.enable_tls = false;
    opt.require_client_cert = false;
    opt.capture_logger = nullptr;
    MtlsServer s(opt);
    int fd = connect_to(s.port());
    auto frame = encode_frame(R"({"v":1,"id":"1","type":"auth.login","payload":{"username":"admin","credential":"s3cret"}})");
    size_t sent = 0;
    while (sent < frame.size()) {
        ssize_t n = ::send(fd, reinterpret_cast<const char*>(frame.data()) + sent, frame.size() - sent, MSG_NOSIGNAL);
        assert(n > 0);
        sent += static_cast<size_t>(n);
    }
    actuator::protocol::FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    bool got = wait_until([&] {
        std::vector<std::byte> b(8192);
        ssize_t n = ::recv(fd, b.data(), b.size(), 0);
        if (n > 0) {
            b.resize(static_cast<size_t>(n));
            auto st = dec.push(std::span<const std::byte>(b.data(), b.size()), frames);
            assert(st.ok());
        }
        return !frames.empty();
    }, 5000);
    assert(got);
    auto resp = parse_resp(frames[0]);
    assert(resp.ok);
    ::close(fd);
}

void test_mtls_required_does_not_lockout_preauthenticated_connection() {
    MtlsServerOptions opt;
    opt.enable_tls = true;
    opt.require_client_cert = true;
    opt.capture_logger = nullptr;
    MtlsServer s(opt);
    auto c = connect_tls(s.port(), fixture("client.crt"), fixture("client.key"));
    for (int i = 0; i < 8; ++i) {
        auto bad = req_resp(c,
                            std::string(R"({"v":1,"id":"b)") + std::to_string(i) +
                                R"(","type":"auth.login","payload":{"username":"admin","credential":"wrong"}})");
        assert(!bad.ok);
        assert(bad.code == "UNAUTHORIZED");
    }
    auto cmd = req_resp(c, R"({"v":1,"id":"ok","type":"command.exec","payload":{"command":"/bin/echo","args":["alive"]}})", 8000);
    assert(cmd.ok);
    assert(cmd.data.value("stdout", std::string{}).find("alive") != std::string::npos);
}

void test_mtls_logs_do_not_contain_cert_or_credentials() {
    CaptureLogger cap;
    MtlsServerOptions opt;
    opt.enable_tls = true;
    opt.require_client_cert = true;
    opt.capture_logger = &cap;
    MtlsServer s(opt);
    auto c = connect_tls(s.port(), fixture("client.crt"), fixture("client.key"));
    auto login = req_resp(c, R"({"v":1,"id":"1","type":"auth.login","payload":{"username":"admin","credential":"s3cret"}})");
    assert(login.ok);
    auto cmd = req_resp(c, R"({"v":1,"id":"2","type":"command.exec","payload":{"command":"/bin/echo","args":["x"]}})", 8000);
    assert(cmd.ok);
    assert(wait_until([&] { return cap.contains("tls_client_auth"); }, 3000));
    for (const auto& m : cap.messages()) {
        assert(m.find("BEGIN CERTIFICATE") == std::string::npos);
        assert(m.find("BEGIN PRIVATE KEY") == std::string::npos);
        assert(m.find("s3cret") == std::string::npos);
        assert(m.find("client.crt") == std::string::npos);
        assert(m.find("client.key") == std::string::npos);
    }
}

void test_mtls_concurrent_connections_isolated() {
    MtlsServerOptions opt;
    opt.enable_tls = true;
    opt.require_client_cert = true;
    opt.capture_logger = nullptr;
    MtlsServer s(opt);
    auto c1 = connect_tls(s.port(), fixture("client.crt"), fixture("client.key"));
    auto c2 = connect_tls(s.port(), fixture("client.crt"), fixture("client.key"));
    auto r1 = req_resp(c1, R"({"v":1,"id":"1","type":"command.exec","payload":{"command":"/bin/echo","args":["a"]}})", 8000);
    auto r2 = req_resp(c2, R"({"v":1,"id":"2","type":"command.exec","payload":{"command":"/bin/echo","args":["b"]}})", 8000);
    assert(r1.ok);
    assert(r2.ok);
    assert(r1.data.value("stdout", std::string{}).find("a") != std::string::npos);
    assert(r2.data.value("stdout", std::string{}).find("b") != std::string::npos);
}

void test_mtls_required_no_password_config_allows_business() {
    MtlsServerOptions opt;
    opt.enable_tls = true;
    opt.require_client_cert = true;
    opt.password_auth_enabled = false;
    opt.auth_user = "";
    opt.auth_credential = "";
    MtlsServer s(opt);
    auto c = connect_tls(s.port(), fixture("client.crt"), fixture("client.key"));
    auto cmd = req_resp(c, R"({"v":1,"id":"1","type":"command.exec","payload":{"command":"/bin/echo","args":["no-pass"]}})", 8000);
    assert(cmd.ok);
    assert(cmd.code == "OK");
    assert(cmd.data.value("stdout", std::string{}).find("no-pass") != std::string::npos);
}

void test_mtls_required_no_password_config_auth_login_forbidden() {
    MtlsServerOptions opt;
    opt.enable_tls = true;
    opt.require_client_cert = true;
    opt.password_auth_enabled = false;
    opt.auth_user = "";
    opt.auth_credential = "";
    MtlsServer s(opt);
    auto c = connect_tls(s.port(), fixture("client.crt"), fixture("client.key"));
    auto login = req_resp(c, R"({"v":1,"id":"1","type":"auth.login","payload":{"username":"admin","credential":"wrong"}})");
    assert(!login.ok);
    assert(login.code == "FORBIDDEN");
    assert(login.msg == "password authentication disabled");
    assert(login.data.is_object());
    // must assert: same connection can still execute business request successfully
    auto cmd = req_resp(c, R"({"v":1,"id":"2","type":"command.exec","payload":{"command":"/bin/echo","args":["still-ok"]}})", 8000);
    assert(cmd.ok);
    assert(cmd.code == "OK");
    assert(cmd.data.value("stdout", std::string{}).find("still-ok") != std::string::npos);
}

void test_mtls_required_no_password_config_missing_cert_fails() {
    MtlsServerOptions opt;
    opt.enable_tls = true;
    opt.require_client_cert = true;
    opt.password_auth_enabled = false;
    opt.auth_user = "";
    opt.auth_credential = "";
    MtlsServer s(opt);

    auto c = connect_tls(s.port(), {}, {}, false);
    if (c.handshake_ok) {
        char b[64];
        (void)SSL_read(c.ssl, b, sizeof(b));
        ERR_clear_error();
    }

    bool closed_or_error = wait_until([&] {
        char b[64];
        ssize_t r = ::recv(c.fd, b, sizeof(b), MSG_DONTWAIT);
        if (r == 0) return true;
        if (r > 0) return false;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return false;
        return true;
    }, 3000);
    assert(closed_or_error);
}

void test_mtls_required_with_password_config_still_works() {
    MtlsServerOptions opt;
    opt.enable_tls = true;
    opt.require_client_cert = true;
    opt.password_auth_enabled = true;
    opt.auth_user = "admin";
    opt.auth_credential = "s3cret";
    MtlsServer s(opt);
    auto c = connect_tls(s.port(), fixture("client.crt"), fixture("client.key"));
    auto cmd1 = req_resp(c, R"({"v":1,"id":"1","type":"command.exec","payload":{"command":"/bin/echo","args":["preauth"]}})", 8000);
    assert(cmd1.ok);
    auto bad_login = req_resp(c, R"({"v":1,"id":"2","type":"auth.login","payload":{"username":"admin","credential":"wrong"}})");
    assert(!bad_login.ok);
    assert(bad_login.code == "UNAUTHORIZED");
    auto cmd2 = req_resp(c, R"({"v":1,"id":"3","type":"command.exec","payload":{"command":"/bin/echo","args":["after"]}})", 8000);
    assert(cmd2.ok);
}

}  // namespace

int main() {
    std::signal(SIGPIPE, SIG_IGN);
    test_mtls_required_valid_client_cert_skips_auth_login();
    test_mtls_required_missing_client_cert_fails();
    test_mtls_required_untrusted_client_cert_fails();
    test_mtls_required_valid_cert_then_auth_login_compatible();
    test_mtls_off_password_auth_still_works();
    test_plaintext_mode_unchanged_when_tls_unconfigured();
    test_mtls_required_does_not_lockout_preauthenticated_connection();
    test_mtls_logs_do_not_contain_cert_or_credentials();
    // concurrent isolation: in required mode, non-client-cert connection cannot complete; test two mtls connections.
    test_mtls_concurrent_connections_isolated();
    test_mtls_required_no_password_config_allows_business();
    test_mtls_required_no_password_config_auth_login_forbidden();
    test_mtls_required_no_password_config_missing_cert_fails();
    test_mtls_required_with_password_config_still_works();
    return 0;
}
