#pragma once

#include "net/status.hpp"

#include <openssl/ssl.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace actuator::net {

inline constexpr size_t kTlsRecordMax = 16384 + 256;
inline constexpr size_t kTlsMaxRbioBytes = 128 * 1024;
inline constexpr size_t kTlsWriteOverhead = 512;

enum class TlsState : uint8_t {
    Handshake,
    Established,
    Shutdown,
    Failed,
};

struct TlsIoResult {
    enum class Kind : uint8_t {
        Ok,
        WantRead,
        WantWrite,
        Closed,
        Error,
    };

    Kind kind = Kind::Error;
    size_t bytes = 0;       // SSL_read decrypted bytes, or SSL_write consumed plaintext bytes
    std::string reason;     // fixed/non-sensitive reason code
};

class TlsSession {
public:
    // Takes ownership of ssl. rbio/wbio must already be attached via SSL_set_bio.
    TlsSession(SSL* ssl, BIO* rbio, BIO* wbio);
    ~TlsSession();

    TlsSession(const TlsSession&) = delete;
    TlsSession& operator=(const TlsSession&) = delete;
    TlsSession(TlsSession&&) = delete;
    TlsSession& operator=(TlsSession&&) = delete;

    [[nodiscard]] TlsState state() const noexcept;

    // Feed ciphertext into rbio. Caller must enforce rbio upper bound before calling.
    [[nodiscard]] Status feed_ciphertext(std::span<const std::byte> data);

    // Drain ciphertext from wbio into out, at most max_bytes. Returns bytes appended.
    [[nodiscard]] size_t drain_ciphertext(std::vector<std::byte>& out, size_t max_bytes);

    [[nodiscard]] size_t rbio_pending() const noexcept;
    [[nodiscard]] size_t wbio_pending() const noexcept;

    [[nodiscard]] TlsIoResult handshake();
    [[nodiscard]] TlsIoResult read_plaintext(std::span<std::byte> out);
    [[nodiscard]] TlsIoResult write_plaintext(std::span<const std::byte> data);
    [[nodiscard]] TlsIoResult shutdown();

    [[nodiscard]] bool wants_read() const noexcept;
    [[nodiscard]] bool wants_write() const noexcept;

    // Post-handshake mTLS helpers. Returns false/ "<unavailable>" when not established or no peer cert.
    [[nodiscard]] bool peer_verified() const noexcept;
    [[nodiscard]] std::string peer_identity() const;

private:
    void update_wants(TlsIoResult::Kind kind) noexcept;
    [[nodiscard]] TlsIoResult map_ssl_result(int ret, int op_bytes, const char* stage);

    SSL* ssl_ = nullptr;
    BIO* rbio_ = nullptr;
    BIO* wbio_ = nullptr;
    TlsState state_ = TlsState::Handshake;
    bool wants_read_ = false;
    bool wants_write_ = false;
};

}  // namespace actuator::net
