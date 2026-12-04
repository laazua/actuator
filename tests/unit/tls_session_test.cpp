#include "net/tls_session.hpp"
#include "net/tls_context.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include <cassert>
#include <cstring>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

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

struct RawMemSsl {
    SSL_CTX* ctx = nullptr;
    SSL* ssl = nullptr;
    BIO* rbio = nullptr;
    BIO* wbio = nullptr;
    ~RawMemSsl() {
        if (ssl) SSL_free(ssl);
        if (ctx) SSL_CTX_free(ctx);
    }
};

RawMemSsl make_client(const std::filesystem::path& ca_cert) {
    RawMemSsl c;
    c.ctx = SSL_CTX_new(TLS_client_method());
    assert(c.ctx != nullptr);
    SSL_CTX_set_min_proto_version(c.ctx, TLS1_2_VERSION);
    SSL_CTX_set_verify(c.ctx, SSL_VERIFY_NONE, nullptr);
    (void)ca_cert;
    c.ssl = SSL_new(c.ctx);
    assert(c.ssl != nullptr);
    c.rbio = BIO_new(BIO_s_mem());
    c.wbio = BIO_new(BIO_s_mem());
    assert(c.rbio && c.wbio);
    SSL_set_bio(c.ssl, c.rbio, c.wbio);
    SSL_set_connect_state(c.ssl);
    return c;
}

std::unique_ptr<actuator::net::TlsSession> make_server_session(
    const std::shared_ptr<actuator::net::TlsContext>& ctx) {
    SSL* ssl = SSL_new(ctx->native());
    assert(ssl != nullptr);
    BIO* rbio = BIO_new(BIO_s_mem());
    BIO* wbio = BIO_new(BIO_s_mem());
    assert(rbio && wbio);
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_accept_state(ssl);
    return std::make_unique<actuator::net::TlsSession>(ssl, rbio, wbio);
}

void pump_raw_to_session(RawMemSsl& raw, actuator::net::TlsSession& sess) {
    char buf[4096];
    while (true) {
        const int n = BIO_read(raw.wbio, buf, sizeof(buf));
        if (n <= 0) break;
        auto st = sess.feed_ciphertext(
            std::span<const std::byte>(reinterpret_cast<const std::byte*>(buf), static_cast<size_t>(n)));
        assert(st.ok());
    }
}

void pump_session_to_raw(actuator::net::TlsSession& sess, RawMemSsl& raw) {
    std::vector<std::byte> out;
    (void)sess.drain_ciphertext(out, 64 * 1024);
    if (out.empty()) return;
    const char* p = reinterpret_cast<const char*>(out.data());
    size_t left = out.size();
    while (left > 0) {
        int n = BIO_write(raw.rbio, p, static_cast<int>(left));
        assert(n > 0);
        p += n;
        left -= static_cast<size_t>(n);
    }
}

bool do_handshake(RawMemSsl& client, actuator::net::TlsSession& server) {
    for (int i = 0; i < 50; ++i) {
        ERR_clear_error();
        int cr = SSL_do_handshake(client.ssl);
        if (cr != 1) {
            int e = SSL_get_error(client.ssl, cr);
            if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                ERR_clear_error();
            }
        } else {
            ERR_clear_error();
        }
        pump_raw_to_session(client, server);
        auto sr = server.handshake();
        pump_session_to_raw(server, client);
        if (sr.kind == actuator::net::TlsIoResult::Kind::Ok && SSL_is_init_finished(client.ssl)) {
            return true;
        }
        if (sr.kind == actuator::net::TlsIoResult::Kind::Error || sr.kind == actuator::net::TlsIoResult::Kind::Closed) {
            return false;
        }
    }
    return false;
}

std::shared_ptr<actuator::net::TlsContext> make_server_ctx() {
    actuator::net::TcpServerTlsConfig cfg;
    cfg.enabled = true;
    cfg.cert_file = fixture("server.crt").string();
    cfg.key_file = fixture("server.key").string();
    std::shared_ptr<actuator::net::TlsContext> ctx;
    auto st = actuator::net::TlsContext::Create(cfg, ctx);
    assert(st.ok());
    return ctx;
}

// --- Custom BIO for forcing WANT_READ/WANT_WRITE ---
struct WantBioData {
    BIO* inner = nullptr;
    bool want_read_on_write = false;  // write returns -1, retry_read => SSL WANT_READ
    bool want_write_on_write = false; // write returns -1, retry_write => SSL WANT_WRITE
    bool want_write_on_read = false;
};

static int want_bio_write(BIO* b, const char* buf, int len) {
    auto* d = static_cast<WantBioData*>(BIO_get_data(b));
    if (d == nullptr || d->inner == nullptr) return -1;
    if (d->want_read_on_write) {
        BIO_clear_retry_flags(b);
        BIO_set_retry_read(b);
        return -1;
    }
    if (d->want_write_on_write) {
        BIO_clear_retry_flags(b);
        BIO_set_retry_write(b);
        return -1;
    }
    int n = BIO_write(d->inner, buf, len);
    BIO_clear_retry_flags(b);
    if (n <= 0 && BIO_should_read(d->inner)) BIO_set_retry_read(b);
    if (n <= 0 && BIO_should_write(d->inner)) BIO_set_retry_write(b);
    return n;
}

static int want_bio_read(BIO* b, char* buf, int len) {
    auto* d = static_cast<WantBioData*>(BIO_get_data(b));
    if (d == nullptr || d->inner == nullptr) return -1;
    if (d->want_write_on_read) {
        BIO_clear_retry_flags(b);
        BIO_set_retry_write(b);
        return -1;
    }
    int n = BIO_read(d->inner, buf, len);
    BIO_clear_retry_flags(b);
    if (n <= 0 && BIO_should_read(d->inner)) BIO_set_retry_read(b);
    if (n <= 0 && BIO_should_write(d->inner)) BIO_set_retry_write(b);
    return n;
}

static long want_bio_ctrl(BIO* b, int cmd, long num, void* ptr) {
    auto* d = static_cast<WantBioData*>(BIO_get_data(b));
    if (d == nullptr || d->inner == nullptr) return 0;
    if (cmd == BIO_CTRL_FLUSH) return 1;
    return BIO_ctrl(d->inner, cmd, num, ptr);
}

static int want_bio_create(BIO* b) {
    BIO_set_init(b, 1);
    BIO_set_data(b, nullptr);
    return 1;
}

static int want_bio_destroy(BIO* b) {
    if (b == nullptr) return 0;
    auto* d = static_cast<WantBioData*>(BIO_get_data(b));
    if (d != nullptr) {
        if (d->inner != nullptr) {
            BIO_free(d->inner);
            d->inner = nullptr;
        }
        delete d;
        BIO_set_data(b, nullptr);
    }
    BIO_set_init(b, 0);
    return 1;
}

static BIO_METHOD* want_bio_method() {
    static BIO_METHOD* m = [] {
        BIO_METHOD* mm = BIO_meth_new(BIO_TYPE_MEM, "want_bio");
        BIO_meth_set_write(mm, want_bio_write);
        BIO_meth_set_read(mm, want_bio_read);
        BIO_meth_set_ctrl(mm, want_bio_ctrl);
        BIO_meth_set_create(mm, want_bio_create);
        BIO_meth_set_destroy(mm, want_bio_destroy);
        return mm;
    }();
    return m;
}

BIO* new_want_bio(BIO* inner, WantBioData** out_data) {
    BIO* b = BIO_new(want_bio_method());
    assert(b != nullptr);
    auto* d = new WantBioData{};
    d->inner = inner;
    BIO_set_data(b, d);
    BIO_set_init(b, 1);
    if (out_data) *out_data = d;
    return b;
}

void test_tls_session_handshake_roundtrip() {
    auto ctx = make_server_ctx();
    auto server = make_server_session(ctx);
    auto client = make_client(fixture("server.crt"));
    assert(do_handshake(client, *server));
    assert(server->state() == actuator::net::TlsState::Established);

    const char msg[] = "hello-tls";
    int wn = SSL_write(client.ssl, msg, sizeof(msg) - 1);
    assert(wn == (int)sizeof(msg) - 1);
    pump_raw_to_session(client, *server);
    std::byte plain[64]{};
    auto rr = server->read_plaintext(std::span<std::byte>(plain, sizeof(plain)));
    assert(rr.kind == actuator::net::TlsIoResult::Kind::Ok);
    assert(rr.bytes == sizeof(msg) - 1);
    assert(std::memcmp(plain, msg, rr.bytes) == 0);
}

void test_tls_session_wbio_drained() {
    auto ctx = make_server_ctx();
    auto server = make_server_session(ctx);
    auto hr = server->handshake();
    (void)hr;
    std::vector<std::byte> out;
    const size_t d = server->drain_ciphertext(out, 64 * 1024);
    assert(d == out.size());
    assert(server->wbio_pending() == 0);
}

void test_tls_session_ssl_write_want_read_retry_same_buffer() {
    auto ctx = make_server_ctx();
    SSL* ssl = SSL_new(ctx->native());
    assert(ssl != nullptr);
    BIO* rbio = BIO_new(BIO_s_mem());
    BIO* wbio_inner = BIO_new(BIO_s_mem());
    WantBioData* wdata = nullptr;
    BIO* wbio = new_want_bio(wbio_inner, &wdata);
    SSL_set_bio(ssl, rbio, wbio); // takes ownership
    SSL_set_accept_state(ssl);
    actuator::net::TlsSession server(ssl, rbio, wbio);

    auto client = make_client(fixture("server.crt"));
    for (int i = 0; i < 50 && !SSL_is_init_finished(client.ssl); ++i) {
        ERR_clear_error();
        (void)SSL_do_handshake(client.ssl);
        pump_raw_to_session(client, server);
        (void)server.handshake();
        std::vector<std::byte> out;
        (void)server.drain_ciphertext(out, 64 * 1024);
        for (size_t off = 0; off < out.size();) {
            int n = BIO_write(client.rbio, reinterpret_cast<const char*>(out.data() + off),
                              static_cast<int>(out.size() - off));
            assert(n > 0);
            off += static_cast<size_t>(n);
        }
        if (server.state() == actuator::net::TlsState::Established && SSL_is_init_finished(client.ssl)) break;
    }
    assert(server.state() == actuator::net::TlsState::Established);

    // Force next SSL_write to see WANT_READ from wbio custom BIO.
    wdata->want_read_on_write = true;
    const char msg[] = "same-buffer";
    auto wr = server.write_plaintext(std::span<const std::byte>(
        reinterpret_cast<const std::byte*>(msg), sizeof(msg) - 1));
    assert(wr.kind == actuator::net::TlsIoResult::Kind::WantRead);
    assert(wr.bytes == 0);

    // Retry with same buffer/length after condition clears.
    wdata->want_read_on_write = false;
    auto wr2 = server.write_plaintext(std::span<const std::byte>(
        reinterpret_cast<const std::byte*>(msg), sizeof(msg) - 1));
    assert(wr2.kind == actuator::net::TlsIoResult::Kind::Ok);
    assert(wr2.bytes == sizeof(msg) - 1);
}

void test_tls_session_ssl_read_want_write_retry() {
    auto ctx = make_server_ctx();
    SSL* ssl = SSL_new(ctx->native());
    assert(ssl != nullptr);
    BIO* rbio_inner = BIO_new(BIO_s_mem());
    WantBioData* rdata = nullptr;
    BIO* rbio = new_want_bio(rbio_inner, &rdata);
    BIO* wbio = BIO_new(BIO_s_mem());
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_accept_state(ssl);
    actuator::net::TlsSession server(ssl, rbio, wbio);

    auto client = make_client(fixture("server.crt"));
    for (int i = 0; i < 50 && !SSL_is_init_finished(client.ssl); ++i) {
        ERR_clear_error();
        (void)SSL_do_handshake(client.ssl);
        char buf[4096];
        while (true) {
            int n = BIO_read(client.wbio, buf, sizeof(buf));
            if (n <= 0) break;
            int wn2 = BIO_write(rbio_inner, buf, n);
            assert(wn2 == n);
        }
        (void)server.handshake();
        std::vector<std::byte> out;
        (void)server.drain_ciphertext(out, 64 * 1024);
        for (size_t off = 0; off < out.size();) {
            int n = BIO_write(client.rbio, reinterpret_cast<const char*>(out.data() + off),
                              static_cast<int>(out.size() - off));
            assert(n > 0);
            off += static_cast<size_t>(n);
        }
        if (server.state() == actuator::net::TlsState::Established && SSL_is_init_finished(client.ssl)) break;
    }
    assert(server.state() == actuator::net::TlsState::Established);

    const char msg[] = "want-write-retry";
    int wn = SSL_write(client.ssl, msg, sizeof(msg) - 1);
    assert(wn == (int)sizeof(msg) - 1);
    char buf[4096];
    while (true) {
        int n = BIO_read(client.wbio, buf, sizeof(buf));
        if (n <= 0) break;
        int w2 = BIO_write(rbio_inner, buf, n);
        assert(w2 == n);
    }

    rdata->want_write_on_read = true;
    std::byte plain[64]{};
    auto rr = server.read_plaintext(std::span<std::byte>(plain, sizeof(plain)));
    assert(rr.kind == actuator::net::TlsIoResult::Kind::WantWrite);
    assert(rr.bytes == 0);

    rdata->want_write_on_read = false;
    auto rr2 = server.read_plaintext(std::span<std::byte>(plain, sizeof(plain)));
    assert(rr2.kind == actuator::net::TlsIoResult::Kind::Ok);
    assert(rr2.bytes == sizeof(msg) - 1);
    assert(std::memcmp(plain, msg, rr2.bytes) == 0);
}

void test_tls_handshake_want_write_completes() {
    // Deterministic WANT_WRITE during handshake: block server wbio writes, then unblock and complete.
    auto ctx = make_server_ctx();
    SSL* ssl = SSL_new(ctx->native());
    assert(ssl != nullptr);
    BIO* rbio = BIO_new(BIO_s_mem());
    BIO* wbio_inner = BIO_new(BIO_s_mem());
    WantBioData* wdata = nullptr;
    BIO* wbio = new_want_bio(wbio_inner, &wdata);
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_accept_state(ssl);
    actuator::net::TlsSession server(ssl, rbio, wbio);

    auto client = make_client(fixture("server.crt"));
    // Push client hello into server rbio.
    ERR_clear_error();
    (void)SSL_do_handshake(client.ssl);
    pump_raw_to_session(client, server);

    // Block server writes to force WANT_WRITE when it tries to emit handshake flight.
    wdata->want_write_on_write = true;
    bool saw_want_write = false;
    for (int i = 0; i < 20; ++i) {
        auto hr = server.handshake();
        if (hr.kind == actuator::net::TlsIoResult::Kind::WantWrite) {
            saw_want_write = true;
            break;
        }
        if (hr.kind == actuator::net::TlsIoResult::Kind::WantRead) {
            // feed more client data if any
            ERR_clear_error();
            (void)SSL_do_handshake(client.ssl);
            pump_raw_to_session(client, server);
            continue;
        }
        if (hr.kind == actuator::net::TlsIoResult::Kind::Ok) break;
    }
    assert(saw_want_write);

    // Unblock and complete handshake by pumping both sides.
    wdata->want_write_on_write = false;
    bool ok = false;
    for (int i = 0; i < 80; ++i) {
        ERR_clear_error();
        (void)SSL_do_handshake(client.ssl);
        pump_raw_to_session(client, server);
        auto hr = server.handshake();
        std::vector<std::byte> out;
        (void)server.drain_ciphertext(out, 64 * 1024);
        for (size_t off = 0; off < out.size();) {
            int n = BIO_write(client.rbio, reinterpret_cast<const char*>(out.data() + off),
                              static_cast<int>(out.size() - off));
            assert(n > 0);
            off += static_cast<size_t>(n);
        }
        if (hr.kind == actuator::net::TlsIoResult::Kind::Ok && SSL_is_init_finished(client.ssl)) {
            ok = true;
            break;
        }
        if (hr.kind == actuator::net::TlsIoResult::Kind::Error || hr.kind == actuator::net::TlsIoResult::Kind::Closed) {
            break;
        }
    }
    assert(ok);
    assert(server.state() == actuator::net::TlsState::Established);
}

void test_tls_session_wbio_drained_to_queue() {
    // Real evidence: after write, wbio has ciphertext; drain moves it out and wbio becomes empty.
    auto ctx = make_server_ctx();
    auto server = make_server_session(ctx);
    auto client = make_client(fixture("server.crt"));
    assert(do_handshake(client, *server));

    const char msg[] = "drain-me";
    auto wr = server->write_plaintext(std::span<const std::byte>(
        reinterpret_cast<const std::byte*>(msg), sizeof(msg) - 1));
    assert(wr.kind == actuator::net::TlsIoResult::Kind::Ok);
    assert(server->wbio_pending() > 0);

    std::vector<std::byte> drained;
    size_t n = server->drain_ciphertext(drained, 64 * 1024);
    assert(n > 0);
    assert(n == drained.size());
    assert(server->wbio_pending() == 0);

    // Drained ciphertext is decodable by TLS client.
    for (size_t off = 0; off < drained.size();) {
        int w = BIO_write(client.rbio, reinterpret_cast<const char*>(drained.data() + off),
                          static_cast<int>(drained.size() - off));
        assert(w > 0);
        off += static_cast<size_t>(w);
    }
    char plain[64]{};
    ERR_clear_error();
    int r = SSL_read(client.ssl, plain, sizeof(plain));
    assert(r == (int)(sizeof(msg) - 1));
    assert(std::memcmp(plain, msg, (size_t)r) == 0);
}

RawMemSsl make_client_with_cert(const std::filesystem::path& ca_cert,
                                const std::filesystem::path& client_cert,
                                const std::filesystem::path& client_key) {
    RawMemSsl c;
    c.ctx = SSL_CTX_new(TLS_client_method());
    assert(c.ctx != nullptr);
    SSL_CTX_set_min_proto_version(c.ctx, TLS1_2_VERSION);
    SSL_CTX_set_verify(c.ctx, SSL_VERIFY_NONE, nullptr);
    if (!ca_cert.empty()) {
        assert(SSL_CTX_load_verify_locations(c.ctx, ca_cert.string().c_str(), nullptr) == 1);
    }
    assert(SSL_CTX_use_certificate_file(c.ctx, client_cert.string().c_str(), SSL_FILETYPE_PEM) == 1);
    assert(SSL_CTX_use_PrivateKey_file(c.ctx, client_key.string().c_str(), SSL_FILETYPE_PEM) == 1);
    c.ssl = SSL_new(c.ctx);
    assert(c.ssl != nullptr);
    c.rbio = BIO_new(BIO_s_mem());
    c.wbio = BIO_new(BIO_s_mem());
    assert(c.rbio && c.wbio);
    SSL_set_bio(c.ssl, c.rbio, c.wbio);
    SSL_set_connect_state(c.ssl);
    return c;
}

std::shared_ptr<actuator::net::TlsContext> make_server_ctx_required_client_auth() {
    actuator::net::TcpServerTlsConfig cfg;
    cfg.enabled = true;
    cfg.cert_file = fixture("server.crt").string();
    cfg.key_file = fixture("server.key").string();
    cfg.ca_file = fixture("ca.crt").string();
    cfg.client_auth = actuator::net::TlsClientAuthMode::Required;
    std::shared_ptr<actuator::net::TlsContext> ctx;
    auto st = actuator::net::TlsContext::Create(cfg, ctx);
    assert(st.ok());
    return ctx;
}

void test_tls_session_peer_identity_verified_client() {
    auto ctx = make_server_ctx_required_client_auth();
    auto server = make_server_session(ctx);
    auto client = make_client_with_cert({}, fixture("client.crt"), fixture("client.key"));
    assert(do_handshake(client, *server));
    assert(server->state() == actuator::net::TlsState::Established);
    assert(server->peer_verified());
    const std::string id = server->peer_identity();
    assert(id == "client-1");
}

void test_tls_session_peer_identity_unavailable_when_no_cert() {
    auto ctx = make_server_ctx();
    auto server = make_server_session(ctx);
    auto client = make_client(fixture("server.crt"));
    assert(do_handshake(client, *server));
    assert(server->state() == actuator::net::TlsState::Established);
    assert(!server->peer_verified());
    assert(server->peer_identity() == "<unavailable>");
}

}  // namespace

int main() {
    test_tls_session_handshake_roundtrip();
    test_tls_session_wbio_drained();
    test_tls_session_ssl_write_want_read_retry_same_buffer();
    test_tls_session_ssl_read_want_write_retry();
    test_tls_handshake_want_write_completes();
    test_tls_session_wbio_drained_to_queue();
    test_tls_session_peer_identity_verified_client();
    test_tls_session_peer_identity_unavailable_when_no_cert();
    return 0;
}
