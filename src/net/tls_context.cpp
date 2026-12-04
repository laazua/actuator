#include "net/tls_context.hpp"

#include <openssl/err.h>

#include <string>

namespace actuator::net {
namespace {

Status tls_config_error(std::string msg) {
    return Status::InvalidArgument(std::move(msg));
}

void clear_ssl_errors() {
    ERR_clear_error();
}

}  // namespace

TlsContext::~TlsContext() {
    if (ctx_ != nullptr) {
        SSL_CTX_free(ctx_);
        ctx_ = nullptr;
    }
}

Status TlsContext::Create(const TcpServerTlsConfig& cfg, std::shared_ptr<TlsContext>& out) {
    out.reset();
    if (!cfg.enabled) {
        return Status::InvalidArgument("tls not enabled");
    }
    if (cfg.cert_file.empty() || cfg.key_file.empty()) {
        return tls_config_error("tls-cert and tls-key must be both set or both empty");
    }

    clear_ssl_errors();
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == nullptr) {
        clear_ssl_errors();
        return tls_config_error("tls context init failed");
    }

    auto fail = [&](std::string msg) -> Status {
        clear_ssl_errors();
        SSL_CTX_free(ctx);
        return tls_config_error(std::move(msg));
    };

    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
        return fail("tls min protocol version failed");
    }

    unsigned long opts = SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1 |
                         SSL_OP_NO_COMPRESSION;
#ifdef SSL_OP_NO_RENEGOTIATION
    opts |= SSL_OP_NO_RENEGOTIATION;
#endif
    SSL_CTX_set_options(ctx, opts);

#ifdef SSL_MODE_RELEASE_BUFFERS
    SSL_CTX_set_mode(ctx, SSL_MODE_RELEASE_BUFFERS);
#endif

    // TLS1.2 cipher suites: secure defaults, no aNULL/MD5/RC4/3DES/SHA1/kRSA.
    if (SSL_CTX_set_cipher_list(ctx,
                                "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:DHE+CHACHA20:!aNULL:!MD5:!RC4:!3DES:!SHA1:!kRSA") !=
        1) {
        return fail("tls cipher configuration failed");
    }

    // TLS1.3: OpenSSL defaults are secure; set explicit safe suite as defense-in-depth.
#if defined(TLS1_3_VERSION)
    if (SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256") != 1) {
        return fail("tls ciphersuites configuration failed");
    }
#endif

    if (cfg.client_auth == TlsClientAuthMode::Required) {
        if (cfg.ca_file.empty()) {
            return fail("tls ca required");
        }
        if (SSL_CTX_load_verify_locations(ctx, cfg.ca_file.c_str(), nullptr) != 1) {
            return fail("tls ca load failed");
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
        SSL_CTX_set_verify_depth(ctx, 4);
    } else {
        if (!cfg.ca_file.empty()) {
            return fail("tls ca requires client-auth=required");
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    }

    if (SSL_CTX_use_certificate_chain_file(ctx, cfg.cert_file.c_str()) != 1) {
        return fail("tls certificate load failed");
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, cfg.key_file.c_str(), SSL_FILETYPE_PEM) != 1) {
        return fail("tls private key load failed");
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
        return fail("tls certificate/key mismatch");
    }

    clear_ssl_errors();
    auto obj = std::shared_ptr<TlsContext>(new TlsContext());
    obj->ctx_ = ctx;
    out = std::move(obj);
    return Status::Ok();
}

SSL_CTX* TlsContext::native() const noexcept {
    return ctx_;
}

}  // namespace actuator::net
