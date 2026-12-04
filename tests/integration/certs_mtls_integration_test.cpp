#include "certs/cert_generator.hpp"
#include "certs/cert_files.hpp"
#include "command/command_dispatcher.hpp"
#include "command/command_executor.hpp"
#include "dispatch/connection_handler.hpp"
#include "log/stderr_logger.hpp"
#include "net/tcp_server.hpp"
#include "net/tls_context.hpp"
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

#include <atomic>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <filesystem>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using Clock = std::chrono::steady_clock;

namespace {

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
    std::string code;
    nlohmann::json data = nlohmann::json::object();
};

Resp parse_resp(const std::vector<std::byte>& body) {
    auto j = nlohmann::json::parse(to_string_bytes(body));
    Resp r;
    r.ok = j.value("ok", false);
    r.code = j.value("code", std::string{});
    if (j.contains("data") && j["data"].is_object()) r.data = j["data"];
    return r;
}

struct TlsClient {
    SSL_CTX* ctx = nullptr;
    SSL* ssl = nullptr;
    int fd = -1;
    bool handshake_ok = false;
    ~TlsClient() {
        if (ssl) {
            if (handshake_ok) SSL_shutdown(ssl);
            SSL_free(ssl);
        }
        if (ctx) SSL_CTX_free(ctx);
        if (fd >= 0) ::close(fd);
    }
};

TlsClient connect_tls(uint16_t port, const std::filesystem::path& client_cert,
                      const std::filesystem::path& client_key, bool expect_success = true) {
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
    c.handshake_ok = (r == 1);
    if (r != 1) ERR_clear_error();
    if (expect_success) assert(r == 1);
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

Resp req_resp(TlsClient& c, std::string_view req_json, int timeout_ms = 5000) {
    auto frame = encode_frame(req_json);
    assert(ssl_send_all(c.ssl, frame.data(), frame.size()));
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

void run_server(actuator::net::TcpServer& s, std::atomic<bool>& running) {
    running.store(true);
    while (running.load()) {
        auto st = s.poll(20);
        if (!st.ok() || !s.running()) break;
    }
    running.store(false);
}

struct MtlsServer {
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

    MtlsServer(const std::filesystem::path& server_cert, const std::filesystem::path& server_key,
               const std::filesystem::path& ca_cert) {
        const auto base = std::filesystem::temp_directory_path() / "actuator_certs_mtls_it";
        std::error_code ec;
        std::filesystem::create_directories(base, ec);
        auto ts = std::chrono::duration_cast<std::chrono::milliseconds>(
                      std::chrono::system_clock::now().time_since_epoch())
                      .count();
        upload_root = base / ("it_" + std::to_string(::getpid()) + "_" + std::to_string(ts));
        std::filesystem::remove_all(upload_root, ec);
        std::filesystem::create_directories(upload_root, ec);
        const std::string upload_root_real = std::filesystem::weakly_canonical(upload_root).string();

        logger = std::make_shared<actuator::log::StderrLogger>();
        deps = std::make_shared<actuator::dispatch::ConnectionHandlerDeps>();

        actuator::dispatch::ConnectionHandlerConfig hcfg;
        hcfg.auth_user = "admin";
        hcfg.auth_credential = "s3cret";
        hcfg.password_auth_enabled = true;
        hcfg.logger = logger.get();
        handler = actuator::dispatch::ConnectionHandler::Create(hcfg, deps);
        assert(handler.has_value());

        actuator::net::TcpServerConfig scfg;
        scfg.bind_address = "127.0.0.1";
        scfg.port = 0;
        scfg.logger = std::static_pointer_cast<actuator::log::Logger>(logger);
        scfg.tls.enabled = true;
        scfg.tls.cert_file = server_cert.string();
        scfg.tls.key_file = server_key.string();
        scfg.tls.ca_file = ca_cert.string();
        scfg.tls.client_auth = actuator::net::TlsClientAuthMode::Required;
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

struct TmpDir {
    std::filesystem::path p;
    explicit TmpDir(const std::string& name) {
        p = std::filesystem::temp_directory_path() /
            ("actuator_certs_it_" + name + "_" + std::to_string(::getpid()));
        std::filesystem::remove_all(p);
        std::filesystem::create_directories(p);
    }
    ~TmpDir() { std::error_code ec; std::filesystem::remove_all(p, ec); }
};

void write_generated(const std::filesystem::path& dir, const actuator::certs::GeneratedAll& all) {
    std::filesystem::create_directories(dir);
    auto files = std::vector<actuator::certs::FileToWrite>{
        {dir / "ca.crt", all.ca.cert_pem, false},
        {dir / "server.crt", all.server.cert_pem, false},
        {dir / "client.crt", all.client.cert_pem, false},
        {dir / "ca.key", all.ca.key_pem, true},
        {dir / "server.key", all.server.key_pem, true},
        {dir / "client.key", all.client.key_pem, true},
    };
    auto err = actuator::certs::PublishFilesAtomically(files);
    assert(!err.has_value());
}

void test_generated_certs_load_with_tls_context() {
    TmpDir td("load");
    actuator::certs::CertGenerateOptions opt;
    opt.server_sans = {{actuator::certs::SanType::Dns, "localhost"}, {actuator::certs::SanType::Ip, "127.0.0.1"}};
    actuator::certs::GeneratedAll all;
    assert(!actuator::certs::GenerateAll(opt, all).has_value());
    write_generated(td.p, all);

    actuator::net::TcpServerTlsConfig cfg;
    cfg.enabled = true;
    cfg.cert_file = (td.p / "server.crt").string();
    cfg.key_file = (td.p / "server.key").string();
    std::shared_ptr<actuator::net::TlsContext> ctx;
    auto st = actuator::net::TlsContext::Create(cfg, ctx);
    assert(st.ok());
    assert(ctx != nullptr);
}

void test_generated_certs_mtls_handshake_and_business() {
    TmpDir td("mtls");
    actuator::certs::CertGenerateOptions opt;
    opt.server_sans = {{actuator::certs::SanType::Dns, "localhost"}, {actuator::certs::SanType::Ip, "127.0.0.1"}};
    actuator::certs::GeneratedAll all;
    assert(!actuator::certs::GenerateAll(opt, all).has_value());
    write_generated(td.p, all);

    MtlsServer s(td.p / "server.crt", td.p / "server.key", td.p / "ca.crt");
    auto c = connect_tls(s.port(), td.p / "client.crt", td.p / "client.key");
    auto cmd = req_resp(c, R"({"v":1,"id":"1","type":"command.exec","payload":{"command":"/bin/echo","args":["hello"]}})", 8000);
    assert(cmd.ok);
    assert(cmd.code == "OK");
    assert(cmd.data.value("stdout", std::string{}).find("hello") != std::string::npos);
}

void test_generated_node_server_cert_works_with_same_ca() {
    TmpDir td("node2");
    actuator::certs::CertGenerateOptions opt;
    opt.server_sans = {{actuator::certs::SanType::Dns, "node1"}, {actuator::certs::SanType::Ip, "127.0.0.1"}};
    actuator::certs::GeneratedAll all;
    assert(!actuator::certs::GenerateAll(opt, all).has_value());
    write_generated(td.p / "node1", all);

    actuator::certs::CertServerOptions sopt;
    sopt.ca_cert = td.p / "node1" / "ca.crt";
    sopt.ca_key = td.p / "node1" / "ca.key";
    sopt.out_dir = td.p / "node2";
    sopt.server_sans = {{actuator::certs::SanType::Dns, "node2"}, {actuator::certs::SanType::Ip, "127.0.0.1"}};
    actuator::certs::GeneratedPem node2;
    assert(!actuator::certs::GenerateServerFromCa(sopt, node2).has_value());
    std::filesystem::create_directories(sopt.out_dir);
    auto files = std::vector<actuator::certs::FileToWrite>{
        {sopt.out_dir / "server.crt", node2.cert_pem, false},
        {sopt.out_dir / "server.key", node2.key_pem, true},
    };
    assert(!actuator::certs::PublishFilesAtomically(files).has_value());

    MtlsServer s(td.p / "node2" / "server.crt", td.p / "node2" / "server.key", td.p / "node1" / "ca.crt");
    auto c = connect_tls(s.port(), td.p / "node1" / "client.crt", td.p / "node1" / "client.key");
    auto cmd = req_resp(c, R"({"v":1,"id":"2","type":"command.exec","payload":{"command":"/bin/echo","args":["node2"]}})", 8000);
    assert(cmd.ok);
    assert(cmd.data.value("stdout", std::string{}).find("node2") != std::string::npos);
}

void test_generated_certs_mtls_rejects_no_client_cert() {
    TmpDir td("nocert");
    actuator::certs::CertGenerateOptions opt;
    opt.server_sans = {{actuator::certs::SanType::Dns, "localhost"}, {actuator::certs::SanType::Ip, "127.0.0.1"}};
    actuator::certs::GeneratedAll all;
    assert(!actuator::certs::GenerateAll(opt, all).has_value());
    write_generated(td.p, all);

    MtlsServer s(td.p / "server.crt", td.p / "server.key", td.p / "ca.crt");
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
    assert(!c.handshake_ok || closed_or_error);
}

}  // namespace

int main() {
    test_generated_certs_load_with_tls_context();
    test_generated_certs_mtls_handshake_and_business();
    test_generated_node_server_cert_works_with_same_ca();
    test_generated_certs_mtls_rejects_no_client_cert();
    std::fprintf(stderr, "certs_mtls_integration_test: OK\n");
    return 0;
}
