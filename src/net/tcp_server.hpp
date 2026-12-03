#pragma once

#include "net/connection.hpp"
#include "net/logger.hpp"
#include "net/status.hpp"
#include "net/tcp_server_config.hpp"
#include "net/tls_context.hpp"
#include "net/unique_fd.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <span>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <vector>

namespace actuator::net {

struct Callbacks {
    std::function<void(Connection&)> on_accept;
    std::function<void(Connection&, std::span<const std::byte>)> on_data;
    std::function<void(Connection&, std::string_view reason)> on_close;
    std::function<void(Connection*, std::string_view stage, const std::error_code& ec)> on_error;
};

class TcpServer {
public:
    explicit TcpServer(TcpServerConfig config, Callbacks callbacks = {});
    ~TcpServer();

    TcpServer(const TcpServer&) = delete;
    TcpServer& operator=(const TcpServer&) = delete;

    [[nodiscard]] Status start();
    void stop();
    [[nodiscard]] Status run();
    [[nodiscard]] Status poll(int timeout_ms = -1);

    // Thread-safe: enqueue task for poll-thread execution. Returns false when not accepting posts.
    [[nodiscard]] bool post(std::function<void()> task);

    // Test hook: force post() to return false. Not for production use.
    void set_fail_post_for_test(bool v) noexcept;

    [[nodiscard]] bool running() const noexcept;
    [[nodiscard]] uint16_t local_port() const noexcept;
    [[nodiscard]] size_t connection_count() const noexcept;
    [[nodiscard]] Connection* find_connection(int fd);

private:
    friend class Connection;

    void request_epollout(Connection& conn);
    void mark_close(Connection& conn, std::string_view reason);

    [[nodiscard]] Status validate_config() const;
    [[nodiscard]] Status init_listen_socket();
    [[nodiscard]] Status init_epoll_and_wakeup();
    [[nodiscard]] Status add_epoll(int fd, uint32_t events);
    [[nodiscard]] Status mod_epoll(int fd, uint32_t events);
    void del_epoll(int fd) noexcept;

    void accept_loop();
    void handle_client_event(int fd, uint32_t events);
    void read_loop(Connection& conn);
    void flush_write_queue(Connection& conn);
    void drive_tls(Connection& conn);
    void read_or_drive_tls(Connection& conn);
    void update_epoll_by_wants(Connection& conn);
    [[nodiscard]] bool create_tls_session_for_connection(Connection& conn);
    void dispatch_on_accept(Connection& conn);
    void dispatch_on_data(Connection& conn, std::span<const std::byte> data);
    void dispatch_on_close(Connection& conn, std::string_view reason);
    void dispatch_on_error(Connection* conn, std::string_view stage, const std::error_code& ec);

    [[nodiscard]] bool conn_unavailable_after_callback(int fd);
    void cleanup_pending_closes();
    void shutdown_internal();
    void drain_wakeup() noexcept;
    void drain_posted_tasks() noexcept;
    void stop_accepting_posts() noexcept;
    void wakeup() noexcept;
    void log(actuator::log::LogLevel level, std::string_view message) const;

    TcpServerConfig config_;
    Callbacks callbacks_;
    actuator::log::Logger* logger_ = nullptr;
    actuator::log::NullLogger null_logger_;
    std::shared_ptr<TlsContext> tls_ctx_;

    UniqueFd listen_fd_;
    UniqueFd epoll_fd_;
    UniqueFd wakeup_fd_;

    std::atomic<bool> stop_requested_{false};
    std::atomic<bool> fail_post_for_test_{false};
    bool running_ = false;
    uint16_t local_port_ = 0;
    uint64_t next_conn_id_ = 1;

    std::unordered_map<int, Connection> connections_;
    std::vector<int> pending_close_fds_;

    mutable std::mutex post_mu_;
    bool accepting_posts_ = false;
    std::vector<std::function<void()>> posted_tasks_;
};

}  // namespace actuator::net
