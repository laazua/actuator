#pragma once

#include "net/endpoint.hpp"
#include "net/status.hpp"
#include "net/tls_session.hpp"
#include "net/unique_fd.hpp"

#include <any>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace actuator::net {

class TcpServer;

class Connection {
public:
    using Id = uint64_t;

    Connection(Id id, UniqueFd fd, PeerEndpoint peer, size_t read_buffer_size, size_t max_write_queue_bytes,
               TcpServer& server);

    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
    Connection(Connection&&) = delete;
    Connection& operator=(Connection&&) = delete;

    [[nodiscard]] Id id() const noexcept;
    [[nodiscard]] int fd() const noexcept;
    [[nodiscard]] const PeerEndpoint& peer() const noexcept;
    [[nodiscard]] bool closed() const noexcept;

    [[nodiscard]] Status send(std::span<const std::byte> data);
    [[nodiscard]] Status send(std::string_view data);

    // Closes with the default "client_close" reason.
    void close();
    // Closes with an explicit reason. `reason` must be a fixed server-side literal
    // (never client input): it is written verbatim into the close audit log.
    void close(std::string_view reason);
    [[nodiscard]] std::any& context() noexcept;
    [[nodiscard]] const std::any& context() const noexcept;
    [[nodiscard]] bool mtls_authenticated() const noexcept;
    [[nodiscard]] const std::string& mtls_peer_identity() const noexcept;

private:
    friend class TcpServer;

    [[nodiscard]] bool closing() const noexcept;
    void mark_closing(std::string_view reason);
    [[nodiscard]] const std::string& close_reason() const noexcept;
    [[nodiscard]] bool has_pending_write() const noexcept;
    [[nodiscard]] size_t queued_bytes() const noexcept;
    [[nodiscard]] std::span<std::byte> read_buffer() noexcept;

    // Internal write queue operations used by TcpServer flush.
    [[nodiscard]] std::span<const std::byte> pending_write_chunk() const noexcept;
    void advance_write_queue(size_t n);
    void clear_write_queue();

    [[nodiscard]] bool tls_active() const noexcept;
    [[nodiscard]] bool tls_established() const noexcept;
    [[nodiscard]] bool tls_has_pending_plaintext() const noexcept;
    [[nodiscard]] size_t tls_pending_plain_bytes() const noexcept;
    [[nodiscard]] bool tls_wants_read() const noexcept;
    [[nodiscard]] bool tls_wants_write() const noexcept;
    void tls_set_wants(bool want_read, bool want_write) noexcept;
    void clear_tls_pending_plaintext() noexcept;
    [[nodiscard]] Status tls_drain_wbio_to_write_queue();
    [[nodiscard]] Status tls_enqueue_plaintext(std::span<const std::byte> data);
    void set_mtls_preauth(std::string peer_identity);
    [[nodiscard]] bool mtls_post_check_done() const noexcept;
    void set_mtls_post_check_done() noexcept;

    Id id_ = 0;
    UniqueFd fd_;
    PeerEndpoint peer_;
    TcpServer* server_ = nullptr;
    std::any context_;

    std::vector<std::byte> read_buffer_;
    std::vector<std::byte> write_queue_;
    size_t write_offset_ = 0;
    size_t max_write_queue_bytes_ = 0;

    std::unique_ptr<TlsSession> tls_;
    std::deque<std::vector<std::byte>> tls_pending_plaintext_;
    size_t tls_pending_plain_bytes_ = 0;
    bool tls_last_want_read_ = false;
    bool tls_last_want_write_ = false;

    bool mtls_authenticated_ = false;
    std::string mtls_peer_identity_;
    bool mtls_post_check_done_ = false;

    bool closing_ = false;
    bool close_notified_ = false;
    std::string close_reason_;
};

}  // namespace actuator::net
