#pragma once

#include "net/status.hpp"
#include "net/tcp_server_config.hpp"

#include <openssl/ssl.h>

#include <memory>

namespace actuator::net {

class TlsContext {
public:
    ~TlsContext();

    TlsContext(const TlsContext&) = delete;
    TlsContext& operator=(const TlsContext&) = delete;
    TlsContext(TlsContext&&) = delete;
    TlsContext& operator=(TlsContext&&) = delete;

    // Loads cert/key and configures secure defaults. Errors are non-sensitive (no paths/contents).
    [[nodiscard]] static Status Create(const TcpServerTlsConfig& cfg, std::shared_ptr<TlsContext>& out);

    [[nodiscard]] SSL_CTX* native() const noexcept;

private:
    TlsContext() = default;
    SSL_CTX* ctx_ = nullptr;
};

}  // namespace actuator::net
