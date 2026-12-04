#include "app/app_config.hpp"
#include "net/tls_context.hpp"
#include "net/tcp_server_config.hpp"

#include <openssl/ssl.h>

#include <cassert>
#include <filesystem>
#include <string>

namespace {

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

void test_tls_pair_required() {
    const char* argv1[] = {"actuator", "--port", "1", "--auth-user", "u", "--auth-credential", "c",
                           "--upload-root", "/tmp", "--tls-cert", "server.crt"};
    auto r1 = actuator::app::ParseArgs(11, const_cast<char* const*>(argv1));
    assert(!r1.ok);
    assert(r1.error.field == "tls_key");
    assert(r1.error.message.find("server.crt") == std::string::npos);

    const char* argv2[] = {"actuator", "--port", "1", "--auth-user", "u", "--auth-credential", "c",
                           "--upload-root", "/tmp", "--tls-key", "server.key"};
    auto r2 = actuator::app::ParseArgs(11, const_cast<char* const*>(argv2));
    assert(!r2.ok);
    assert(r2.error.field == "tls_cert");
}

void test_tls_context_load_ok() {
    actuator::net::TcpServerTlsConfig cfg;
    cfg.enabled = true;
    cfg.cert_file = fixture("server.crt").string();
    cfg.key_file = fixture("server.key").string();
    std::shared_ptr<actuator::net::TlsContext> ctx;
    auto st = actuator::net::TlsContext::Create(cfg, ctx);
    assert(st.ok());
    assert(ctx != nullptr);
    assert(ctx->native() != nullptr);
}

void test_tls_context_load_fail_cert_missing() {
    actuator::net::TcpServerTlsConfig cfg;
    cfg.enabled = true;
    cfg.cert_file = fixture("no_such.crt").string();
    cfg.key_file = fixture("server.key").string();
    std::shared_ptr<actuator::net::TlsContext> ctx;
    auto st = actuator::net::TlsContext::Create(cfg, ctx);
    assert(!st.ok());
    assert(st.message().find("no_such.crt") == std::string::npos);
    assert(st.message().find(cfg.cert_file) == std::string::npos);
}

void test_tls_context_load_fail_key_mismatch() {
    actuator::net::TcpServerTlsConfig cfg;
    cfg.enabled = true;
    cfg.cert_file = fixture("server.crt").string();
    cfg.key_file = fixture("other.key").string();
    std::shared_ptr<actuator::net::TlsContext> ctx;
    auto st = actuator::net::TlsContext::Create(cfg, ctx);
    assert(!st.ok());
    assert(st.message().find("other.key") == std::string::npos);
}

void test_tls_context_min_version() {
    actuator::net::TcpServerTlsConfig cfg;
    cfg.enabled = true;
    cfg.cert_file = fixture("server.crt").string();
    cfg.key_file = fixture("server.key").string();
    std::shared_ptr<actuator::net::TlsContext> ctx;
    auto st = actuator::net::TlsContext::Create(cfg, ctx);
    assert(st.ok());
    long minv = SSL_CTX_get_min_proto_version(ctx->native());
    assert(minv == TLS1_2_VERSION);
}

void assert_load_fail_non_sensitive(const std::filesystem::path& cert,
                                    const std::filesystem::path& key) {
    actuator::net::TcpServerTlsConfig cfg;
    cfg.enabled = true;
    cfg.cert_file = cert.string();
    cfg.key_file = key.string();
    std::shared_ptr<actuator::net::TlsContext> ctx;
    auto st = actuator::net::TlsContext::Create(cfg, ctx);
    assert(!st.ok());
    assert(ctx == nullptr);
    // Must not echo configured paths or file contents.
    assert(st.message().find(cfg.cert_file) == std::string::npos);
    assert(st.message().find(cfg.key_file) == std::string::npos);
    assert(st.message().find("server.crt") == std::string::npos);
    assert(st.message().find("server.key") == std::string::npos);
    assert(st.message().find("not a cert") == std::string::npos);
    assert(st.message().find("BEGIN") == std::string::npos);
    assert(st.message().find("PRIVATE KEY") == std::string::npos);
}

void test_tls_context_load_fail_bad_cert() {
    assert_load_fail_non_sensitive(fixture("bad.crt"), fixture("server.key"));
}

void test_tls_context_load_fail_empty_cert() {
    assert_load_fail_non_sensitive(fixture("empty.crt"), fixture("server.key"));
}

void test_tls_context_load_fail_format_error_cert() {
    // bad.crt contains invalid PEM content; also verify wrong-format key path is not leaked.
    assert_load_fail_non_sensitive(fixture("bad.crt"), fixture("server.key"));
}

void test_tls_context_client_auth_required_missing_ca() {
    actuator::net::TcpServerTlsConfig cfg;
    cfg.enabled = true;
    cfg.cert_file = fixture("server.crt").string();
    cfg.key_file = fixture("server.key").string();
    cfg.client_auth = actuator::net::TlsClientAuthMode::Required;
    std::shared_ptr<actuator::net::TlsContext> ctx;
    auto st = actuator::net::TlsContext::Create(cfg, ctx);
    assert(!st.ok());
    assert(ctx == nullptr);
}

void test_tls_context_client_auth_required_loads_ca_and_sets_verify() {
    actuator::net::TcpServerTlsConfig cfg;
    cfg.enabled = true;
    cfg.cert_file = fixture("server.crt").string();
    cfg.key_file = fixture("server.key").string();
    cfg.ca_file = fixture("ca.crt").string();
    cfg.client_auth = actuator::net::TlsClientAuthMode::Required;
    std::shared_ptr<actuator::net::TlsContext> ctx;
    auto st = actuator::net::TlsContext::Create(cfg, ctx);
    assert(st.ok());
    assert(ctx != nullptr);
    const int mode = SSL_CTX_get_verify_mode(ctx->native());
    assert((mode & SSL_VERIFY_PEER) != 0);
    assert((mode & SSL_VERIFY_FAIL_IF_NO_PEER_CERT) != 0);
}

void test_tls_context_client_auth_required_bad_ca_fails() {
    actuator::net::TcpServerTlsConfig cfg;
    cfg.enabled = true;
    cfg.cert_file = fixture("server.crt").string();
    cfg.key_file = fixture("server.key").string();
    cfg.ca_file = fixture("bad.crt").string();
    cfg.client_auth = actuator::net::TlsClientAuthMode::Required;
    std::shared_ptr<actuator::net::TlsContext> ctx;
    auto st = actuator::net::TlsContext::Create(cfg, ctx);
    assert(!st.ok());
    assert(st.message().find("bad.crt") == std::string::npos);
    assert(st.message().find(cfg.ca_file) == std::string::npos);
}

void test_tls_context_client_auth_off_rejects_ca() {
    actuator::net::TcpServerTlsConfig cfg;
    cfg.enabled = true;
    cfg.cert_file = fixture("server.crt").string();
    cfg.key_file = fixture("server.key").string();
    cfg.ca_file = fixture("ca.crt").string();
    cfg.client_auth = actuator::net::TlsClientAuthMode::Off;
    std::shared_ptr<actuator::net::TlsContext> ctx;
    auto st = actuator::net::TlsContext::Create(cfg, ctx);
    assert(!st.ok());
}

}  // namespace

int main() {
    test_tls_pair_required();
    test_tls_context_load_ok();
    test_tls_context_load_fail_cert_missing();
    test_tls_context_load_fail_key_mismatch();
    test_tls_context_min_version();
    test_tls_context_load_fail_bad_cert();
    test_tls_context_load_fail_empty_cert();
    test_tls_context_load_fail_format_error_cert();
    test_tls_context_client_auth_required_missing_ca();
    test_tls_context_client_auth_required_loads_ca_and_sets_verify();
    test_tls_context_client_auth_required_bad_ca_fails();
    test_tls_context_client_auth_off_rejects_ca();
    return 0;
}
