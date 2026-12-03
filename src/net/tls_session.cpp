#include "net/tls_session.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>

#include <algorithm>
#include <climits>
#include <utility>

namespace actuator::net {
namespace {

void clear_ssl_errors() {
    ERR_clear_error();
}

TlsIoResult make_result(TlsIoResult::Kind kind, size_t bytes = 0, std::string reason = {}) {
    TlsIoResult r;
    r.kind = kind;
    r.bytes = bytes;
    r.reason = std::move(reason);
    return r;
}

}  // namespace

TlsSession::TlsSession(SSL* ssl, BIO* rbio, BIO* wbio) : ssl_(ssl), rbio_(rbio), wbio_(wbio) {}

TlsSession::~TlsSession() {
    if (ssl_ != nullptr) {
        // SSL_free also frees associated BIOs.
        SSL_free(ssl_);
        ssl_ = nullptr;
        rbio_ = nullptr;
        wbio_ = nullptr;
    }
}

TlsState TlsSession::state() const noexcept {
    return state_;
}

Status TlsSession::feed_ciphertext(std::span<const std::byte> data) {
    if (ssl_ == nullptr || rbio_ == nullptr) {
        return Status::InvalidArgument("tls session not initialized");
    }
    if (data.empty()) {
        return Status::Ok();
    }
    const char* ptr = reinterpret_cast<const char*>(data.data());
    size_t left = data.size();
    while (left > 0) {
        const int chunk = static_cast<int>(std::min<size_t>(left, static_cast<size_t>(INT_MAX)));
        const int n = BIO_write(rbio_, ptr, chunk);
        if (n > 0) {
            ptr += n;
            left -= static_cast<size_t>(n);
            continue;
        }
        clear_ssl_errors();
        state_ = TlsState::Failed;
        return Status::IoError("tls rbio write failed");
    }
    return Status::Ok();
}

size_t TlsSession::drain_ciphertext(std::vector<std::byte>& out, size_t max_bytes) {
    if (ssl_ == nullptr || wbio_ == nullptr || max_bytes == 0) {
        return 0;
    }
    size_t drained = 0;
    while (drained < max_bytes) {
        const size_t pending = wbio_pending();
        if (pending == 0) {
            break;
        }
        const size_t want = std::min(max_bytes - drained, pending);
        const size_t old_size = out.size();
        out.resize(old_size + want);
        const int n = BIO_read(wbio_, out.data() + old_size, static_cast<int>(want));
        if (n > 0) {
            const size_t got = static_cast<size_t>(n);
            if (got < want) {
                out.resize(old_size + got);
            }
            drained += got;
            continue;
        }
        out.resize(old_size);
        clear_ssl_errors();
        break;
    }
    return drained;
}

size_t TlsSession::rbio_pending() const noexcept {
    if (rbio_ == nullptr) {
        return 0;
    }
    const size_t p = BIO_ctrl_pending(rbio_);
    return p;
}

size_t TlsSession::wbio_pending() const noexcept {
    if (wbio_ == nullptr) {
        return 0;
    }
    const size_t p = BIO_ctrl_pending(wbio_);
    return p;
}

void TlsSession::update_wants(TlsIoResult::Kind kind) noexcept {
    switch (kind) {
        case TlsIoResult::Kind::WantRead:
            wants_read_ = true;
            wants_write_ = false;
            break;
        case TlsIoResult::Kind::WantWrite:
            wants_read_ = false;
            wants_write_ = true;
            break;
        case TlsIoResult::Kind::Ok:
        case TlsIoResult::Kind::Closed:
        case TlsIoResult::Kind::Error:
        default:
            wants_read_ = false;
            wants_write_ = false;
            break;
    }
}

TlsIoResult TlsSession::map_ssl_result(int ret, int op_bytes, const char* stage) {
    (void)op_bytes;
    if (ret > 0) {
        clear_ssl_errors();
        auto r = make_result(TlsIoResult::Kind::Ok, static_cast<size_t>(ret));
        update_wants(r.kind);
        return r;
    }
    const int err = SSL_get_error(ssl_, ret);
    if (err == SSL_ERROR_WANT_READ) {
        clear_ssl_errors();
        auto r = make_result(TlsIoResult::Kind::WantRead);
        update_wants(r.kind);
        return r;
    }
    if (err == SSL_ERROR_WANT_WRITE) {
        clear_ssl_errors();
        auto r = make_result(TlsIoResult::Kind::WantWrite);
        update_wants(r.kind);
        return r;
    }
    if (err == SSL_ERROR_ZERO_RETURN) {
        clear_ssl_errors();
        state_ = TlsState::Shutdown;
        auto r = make_result(TlsIoResult::Kind::Closed, 0, "peer_closed");
        update_wants(r.kind);
        return r;
    }
    if (err == SSL_ERROR_SYSCALL) {
        const unsigned long q = ERR_peek_error();
        clear_ssl_errors();
        if (q == 0 && ret == 0) {
            state_ = TlsState::Failed;
            auto r = make_result(TlsIoResult::Kind::Closed, 0, "peer_closed");
            update_wants(r.kind);
            return r;
        }
        state_ = TlsState::Failed;
        std::string reason = std::string("tls_io_error:") + stage;
        auto r = make_result(TlsIoResult::Kind::Error, 0, std::move(reason));
        update_wants(r.kind);
        return r;
    }

    clear_ssl_errors();
    state_ = TlsState::Failed;
    std::string reason = std::string("tls_io_error:") + stage;
    auto r = make_result(TlsIoResult::Kind::Error, 0, std::move(reason));
    update_wants(r.kind);
    return r;
}

TlsIoResult TlsSession::handshake() {
    if (ssl_ == nullptr) {
        state_ = TlsState::Failed;
        auto r = make_result(TlsIoResult::Kind::Error, 0, "tls_handshake_failed");
        update_wants(r.kind);
        return r;
    }
    if (state_ == TlsState::Established) {
        auto r = make_result(TlsIoResult::Kind::Ok);
        update_wants(r.kind);
        return r;
    }
    if (state_ == TlsState::Failed || state_ == TlsState::Shutdown) {
        auto r = make_result(TlsIoResult::Kind::Error, 0, "tls_handshake_failed");
        update_wants(r.kind);
        return r;
    }

    const int ret = SSL_do_handshake(ssl_);
    if (ret == 1) {
        clear_ssl_errors();
        state_ = TlsState::Established;
        auto r = make_result(TlsIoResult::Kind::Ok);
        update_wants(r.kind);
        return r;
    }
    TlsIoResult r = map_ssl_result(ret, 0, "handshake");
    if (r.kind == TlsIoResult::Kind::Error) {
        r.reason = "tls_handshake_failed";
    }
    if (r.kind == TlsIoResult::Kind::Closed) {
        r.reason = "peer_closed";
    }
    return r;
}

TlsIoResult TlsSession::read_plaintext(std::span<std::byte> out) {
    if (ssl_ == nullptr || state_ != TlsState::Established) {
        auto r = make_result(TlsIoResult::Kind::Error, 0, "tls_io_error:read");
        update_wants(r.kind);
        return r;
    }
    if (out.empty()) {
        auto r = make_result(TlsIoResult::Kind::Ok, 0);
        update_wants(r.kind);
        return r;
    }
    const int want = static_cast<int>(std::min<size_t>(out.size(), static_cast<size_t>(INT_MAX)));
    const int ret = SSL_read(ssl_, out.data(), want);
    if (ret > 0) {
        clear_ssl_errors();
        auto r = make_result(TlsIoResult::Kind::Ok, static_cast<size_t>(ret));
        update_wants(r.kind);
        return r;
    }
    TlsIoResult r = map_ssl_result(ret, 0, "read");
    if (r.kind == TlsIoResult::Kind::Error) {
        r.reason = "tls_io_error:read";
    }
    return r;
}

TlsIoResult TlsSession::write_plaintext(std::span<const std::byte> data) {
    if (ssl_ == nullptr || state_ != TlsState::Established) {
        auto r = make_result(TlsIoResult::Kind::Error, 0, "tls_io_error:write");
        update_wants(r.kind);
        return r;
    }
    if (data.empty()) {
        auto r = make_result(TlsIoResult::Kind::Ok, 0);
        update_wants(r.kind);
        return r;
    }
    const int want = static_cast<int>(std::min<size_t>(data.size(), static_cast<size_t>(INT_MAX)));
    const int ret = SSL_write(ssl_, data.data(), want);
    if (ret > 0) {
        clear_ssl_errors();
        auto r = make_result(TlsIoResult::Kind::Ok, static_cast<size_t>(ret));
        update_wants(r.kind);
        return r;
    }
    TlsIoResult r = map_ssl_result(ret, 0, "write");
    if (r.kind == TlsIoResult::Kind::Error) {
        r.reason = "tls_io_error:write";
    }
    return r;
}

TlsIoResult TlsSession::shutdown() {
    if (ssl_ == nullptr) {
        auto r = make_result(TlsIoResult::Kind::Ok);
        update_wants(r.kind);
        return r;
    }
    const int ret = SSL_shutdown(ssl_);
    if (ret == 1 || ret == 0) {
        clear_ssl_errors();
        state_ = TlsState::Shutdown;
        auto r = make_result(TlsIoResult::Kind::Ok, 0);
        update_wants(r.kind);
        return r;
    }
    TlsIoResult r = map_ssl_result(ret, 0, "shutdown");
    if (r.kind == TlsIoResult::Kind::Error || r.kind == TlsIoResult::Kind::Closed) {
        state_ = TlsState::Shutdown;
        r.kind = TlsIoResult::Kind::Ok;
        r.reason.clear();
        update_wants(TlsIoResult::Kind::Ok);
    }
    return r;
}

bool TlsSession::wants_read() const noexcept {
    return wants_read_;
}

bool TlsSession::wants_write() const noexcept {
    return wants_write_;
}

}  // namespace actuator::net
