#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "net/tcp_server.hpp"

#include "net/tls_session.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace actuator::net {
namespace {

std::error_code errno_ec() {
    return std::error_code(errno, std::generic_category());
}

std::string peer_to_string(const PeerEndpoint& peer) {
    return peer.address + ":" + std::to_string(peer.port);
}

PeerEndpoint endpoint_from_sockaddr(const sockaddr_storage& ss, socklen_t len) {
    PeerEndpoint ep;
    char host[INET6_ADDRSTRLEN] = {};
    if (ss.ss_family == AF_INET && len >= static_cast<socklen_t>(sizeof(sockaddr_in))) {
        const auto* in = reinterpret_cast<const sockaddr_in*>(&ss);
        if (::inet_ntop(AF_INET, &in->sin_addr, host, sizeof(host)) != nullptr) {
            ep.address = host;
        }
        ep.port = ntohs(in->sin_port);
    } else if (ss.ss_family == AF_INET6 && len >= static_cast<socklen_t>(sizeof(sockaddr_in6))) {
        const auto* in6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        if (::inet_ntop(AF_INET6, &in6->sin6_addr, host, sizeof(host)) != nullptr) {
            ep.address = host;
        }
        ep.port = ntohs(in6->sin6_port);
    }
    return ep;
}

}  // namespace

TcpServer::TcpServer(TcpServerConfig config, Callbacks callbacks)
    : config_(std::move(config)), callbacks_(std::move(callbacks)) {
    if (config_.logger) {
        logger_ = config_.logger.get();
    } else {
        logger_ = &null_logger_;
    }
}

TcpServer::~TcpServer() {
    stop();
    if (running_) {
        shutdown_internal();
    }
    cleanup_pending_closes();
}

Status TcpServer::validate_config() const {
    if (config_.bind_address.empty()) {
        return Status::InvalidArgument("bind_address must not be empty");
    }
    if (config_.backlog <= 0) {
        return Status::InvalidArgument("backlog must be > 0");
    }
    if (config_.max_connections == 0) {
        return Status::InvalidArgument("max_connections must be > 0");
    }
    if (config_.read_buffer_size == 0) {
        return Status::InvalidArgument("read_buffer_size must be > 0");
    }
    if (config_.max_write_queue_bytes == 0) {
        return Status::InvalidArgument("max_write_queue_bytes must be > 0");
    }
    if (config_.epoll_max_events <= 0) {
        return Status::InvalidArgument("epoll_max_events must be > 0");
    }
    return Status::Ok();
}

void TcpServer::log(actuator::log::LogLevel level, std::string_view message) const {
    if (logger_ != nullptr) {
        logger_->log(level, message);
    }
}

Status TcpServer::add_epoll(int fd, uint32_t events) {
    epoll_event ev{};
    ev.events = events;
    ev.data.fd = fd;
    if (::epoll_ctl(epoll_fd_.get(), EPOLL_CTL_ADD, fd, &ev) != 0) {
        const std::error_code ec = errno_ec();
        return Status::IoError("epoll_ctl ADD failed", ec);
    }
    return Status::Ok();
}

Status TcpServer::mod_epoll(int fd, uint32_t events) {
    epoll_event ev{};
    ev.events = events;
    ev.data.fd = fd;
    if (::epoll_ctl(epoll_fd_.get(), EPOLL_CTL_MOD, fd, &ev) != 0) {
        const std::error_code ec = errno_ec();
        return Status::IoError("epoll_ctl MOD failed", ec);
    }
    return Status::Ok();
}

void TcpServer::del_epoll(int fd) noexcept {
    if (!epoll_fd_.valid() || fd < 0) {
        return;
    }
    if (::epoll_ctl(epoll_fd_.get(), EPOLL_CTL_DEL, fd, nullptr) != 0) {
        const int err = errno;
        if (err != ENOENT && err != EBADF) {
            log(actuator::log::LogLevel::Warn,
                "event=epoll_del_error result=error fd=" + std::to_string(fd) + " ec=" + std::to_string(err));
        }
    }
}

Status TcpServer::init_listen_socket() {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE | AI_NUMERICHOST;

    addrinfo* res = nullptr;
    const std::string port_str = std::to_string(config_.port);
    int gai = ::getaddrinfo(config_.bind_address.c_str(), port_str.c_str(), &hints, &res);
    if (gai != 0) {
        // fallback: try without AI_NUMERICHOST for hostnames like localhost
        hints.ai_flags = AI_PASSIVE;
        gai = ::getaddrinfo(config_.bind_address.c_str(), port_str.c_str(), &hints, &res);
    }
    if (gai != 0) {
        return Status::InvalidArgument("invalid bind_address/port: " + std::string(::gai_strerror(gai)));
    }

    UniqueFd fd;
    std::error_code last_ec;
    for (addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
        const int raw_fd = ::socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, ai->ai_protocol);
        if (raw_fd < 0) {
            last_ec = errno_ec();
            continue;
        }
        UniqueFd cand(raw_fd);
        int one = 1;
        if (::setsockopt(cand.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0) {
            last_ec = errno_ec();
            continue;
        }
        if (::bind(cand.get(), ai->ai_addr, ai->ai_addrlen) != 0) {
            last_ec = errno_ec();
            continue;
        }
        if (::listen(cand.get(), config_.backlog) != 0) {
            last_ec = errno_ec();
            continue;
        }
        fd = std::move(cand);
        break;
    }
    ::freeaddrinfo(res);

    if (!fd.valid()) {
        return Status::IoError("failed to bind/listen", last_ec);
    }

    sockaddr_storage ss{};
    socklen_t slen = sizeof(ss);
    if (::getsockname(fd.get(), reinterpret_cast<sockaddr*>(&ss), &slen) == 0) {
        const PeerEndpoint ep = endpoint_from_sockaddr(ss, slen);
        local_port_ = ep.port;
    } else {
        const std::error_code ec = errno_ec();
        return Status::IoError("getsockname failed", ec);
    }

    listen_fd_ = std::move(fd);
    return Status::Ok();
}

Status TcpServer::init_epoll_and_wakeup() {
    const int ep = ::epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) {
        return Status::IoError("epoll_create1 failed", errno_ec());
    }
    epoll_fd_.reset(ep);

    const int wf = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (wf < 0) {
        const std::error_code ec = errno_ec();
        epoll_fd_.reset();
        return Status::IoError("eventfd failed", ec);
    }
    wakeup_fd_.reset(wf);

    Status st = add_epoll(listen_fd_.get(), EPOLLIN);
    if (!st.ok()) {
        log(actuator::log::LogLevel::Error,
            "event=error result=error stage=epoll_add_listen ec=" + std::to_string(st.error_code().value()) +
                " msg=" + st.message());
        wakeup_fd_.reset();
        epoll_fd_.reset();
        return st;
    }
    st = add_epoll(wakeup_fd_.get(), EPOLLIN);
    if (!st.ok()) {
        log(actuator::log::LogLevel::Error,
            "event=error result=error stage=epoll_add_wakeup ec=" + std::to_string(st.error_code().value()) +
                " msg=" + st.message());
        del_epoll(listen_fd_.get());
        wakeup_fd_.reset();
        epoll_fd_.reset();
        return st;
    }
    return Status::Ok();
}

Status TcpServer::start() {
    if (running_) {
        return Status::Ok();
    }

    const Status cfg = validate_config();
    if (!cfg.ok()) {
        return cfg;
    }

    stop_requested_.store(false, std::memory_order_release);
    pending_close_fds_.clear();
    connections_.clear();
    tls_ctx_.reset();
    {
        std::lock_guard<std::mutex> lk(post_mu_);
        posted_tasks_.clear();
        accepting_posts_ = false;
    }

    if (config_.tls.enabled) {
        std::shared_ptr<TlsContext> ctx;
        const Status tls_st = TlsContext::Create(config_.tls, ctx);
        if (!tls_st.ok()) {
            log(actuator::log::LogLevel::Error,
                "event=tls_config result=fail code=TLS_CONFIG_INVALID msg=" + tls_st.message());
            return tls_st;
        }
        tls_ctx_ = std::move(ctx);
        const std::string ca_mode =
            (config_.tls.client_auth == TlsClientAuthMode::Required) ? "required" : "off";
        log(actuator::log::LogLevel::Info,
            "event=tls_config result=ok mode=tls client_auth=" + ca_mode);
    }

    const Status lst = init_listen_socket();
    if (!lst.ok()) {
        log(actuator::log::LogLevel::Error,
            "event=error result=error stage=listen msg=" + lst.message());
        listen_fd_.reset();
        return lst;
    }

    const Status ep = init_epoll_and_wakeup();
    if (!ep.ok()) {
        listen_fd_.reset();
        local_port_ = 0;
        return ep;
    }

    {
        std::lock_guard<std::mutex> lk(post_mu_);
        accepting_posts_ = true;
    }
    running_ = true;
    log(actuator::log::LogLevel::Info,
        "event=listen result=ok bind=" + config_.bind_address + " local_port=" + std::to_string(local_port_) +
            " backlog=" + std::to_string(config_.backlog));
    return Status::Ok();
}

void TcpServer::drain_wakeup() noexcept {
    if (!wakeup_fd_.valid()) {
        return;
    }
    uint64_t val = 0;
    while (true) {
        const ssize_t n = ::read(wakeup_fd_.get(), &val, sizeof(val));
        if (n == static_cast<ssize_t>(sizeof(val))) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
}

void TcpServer::wakeup() noexcept {
    if (!wakeup_fd_.valid()) {
        return;
    }
    const uint64_t one = 1;
    const ssize_t n = ::write(wakeup_fd_.get(), &one, sizeof(one));
    if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        log(actuator::log::LogLevel::Warn,
            "event=error result=error stage=wakeup_write ec=" + std::to_string(errno_ec().value()));
    }
}

void TcpServer::stop_accepting_posts() noexcept {
    std::lock_guard<std::mutex> lk(post_mu_);
    accepting_posts_ = false;
}

bool TcpServer::post(std::function<void()> task) {
    if (!task) {
        return false;
    }
    {
        std::lock_guard<std::mutex> lk(post_mu_);
        if (fail_post_for_test_.load(std::memory_order_acquire)) {
            return false;
        }
        if (!accepting_posts_ || !running_ || stop_requested_.load(std::memory_order_acquire)) {
            return false;
        }
        try {
            posted_tasks_.push_back(std::move(task));
        } catch (...) {
            return false;
        }
    }
    wakeup();
    return true;
}

void TcpServer::set_fail_post_for_test(bool v) noexcept {
    fail_post_for_test_.store(v, std::memory_order_release);
}

void TcpServer::drain_posted_tasks() noexcept {
    std::vector<std::function<void()>> tasks;
    {
        std::lock_guard<std::mutex> lk(post_mu_);
        if (posted_tasks_.empty()) {
            return;
        }
        tasks.swap(posted_tasks_);
    }
    for (auto& t : tasks) {
        try {
            t();
        } catch (const std::exception&) {
            log(actuator::log::LogLevel::Error,
                "event=error result=error stage=posted_task reason=callback_exception msg=exception");
        } catch (...) {
            log(actuator::log::LogLevel::Error,
                "event=error result=error stage=posted_task reason=callback_exception msg=unknown");
        }
    }
}

void TcpServer::stop() {
    const bool was_requested = stop_requested_.exchange(true, std::memory_order_acq_rel);
    if (!running_ && !listen_fd_.valid() && !epoll_fd_.valid() && !wakeup_fd_.valid()) {
        return;
    }
    if (wakeup_fd_.valid()) {
        const uint64_t one = 1;
        const ssize_t n = ::write(wakeup_fd_.get(), &one, sizeof(one));
        if (n < 0) {
            log(actuator::log::LogLevel::Warn,
                "event=error result=error stage=stop_wakeup ec=" + std::to_string(errno_ec().value()));
        }
    }
    (void)was_requested;
}

Status TcpServer::run() {
    if (!running_ && !listen_fd_.valid()) {
        return Status::NotRunning();
    }
    while (running_ && !stop_requested_.load(std::memory_order_acquire)) {
        const Status st = poll(config_.poll_timeout_ms);
        if (!st.ok()) {
            return st;
        }
    }
    if (stop_requested_.load(std::memory_order_acquire) && (running_ || epoll_fd_.valid() || listen_fd_.valid())) {
        shutdown_internal();
    }
    return Status::Ok();
}

Connection* TcpServer::find_connection(int fd) {
    const auto it = connections_.find(fd);
    if (it == connections_.end()) {
        return nullptr;
    }
    return &it->second;
}

bool TcpServer::conn_unavailable_after_callback(int fd) {
    const Connection* c = find_connection(fd);
    return c == nullptr || c->closing();
}

void TcpServer::mark_close(Connection& conn, std::string_view reason) {
    if (conn.closing()) {
        return;
    }
    conn.mark_closing(reason);
    if (std::find(pending_close_fds_.begin(), pending_close_fds_.end(), conn.fd()) == pending_close_fds_.end()) {
        pending_close_fds_.push_back(conn.fd());
    }
}

void TcpServer::request_epollout(Connection& conn) {
    if (!epoll_fd_.valid() || conn.closing() || !conn.fd_.valid()) {
        return;
    }
    const uint32_t events = EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR | EPOLLOUT;
    const Status st = mod_epoll(conn.fd(), events);
    if (!st.ok()) {
        dispatch_on_error(&conn, "epoll_mod_out", st.error_code());
        mark_close(conn, "epoll_error");
    }
}

void TcpServer::dispatch_on_error(Connection* conn, std::string_view stage, const std::error_code& ec) {
    log(actuator::log::LogLevel::Error,
        "event=error result=error stage=" + std::string(stage) +
            (conn != nullptr ? " conn_id=" + std::to_string(conn->id()) + " fd=" + std::to_string(conn->fd()) : "") +
            " ec=" + std::to_string(ec.value()) + " msg=" + ec.message());
    if (callbacks_.on_error) {
        try {
            callbacks_.on_error(conn, stage, ec);
        } catch (const std::exception&) {
            log(actuator::log::LogLevel::Error,
                std::string("event=error result=error stage=on_error_callback reason=callback_exception msg=exception") +
                    (conn != nullptr ? " conn_id=" + std::to_string(conn->id()) : ""));
            if (conn != nullptr) {
                mark_close(*conn, "callback_exception");
            }
        } catch (...) {
            log(actuator::log::LogLevel::Error,
                std::string("event=error result=error stage=on_error_callback reason=callback_exception msg=unknown") +
                    (conn != nullptr ? " conn_id=" + std::to_string(conn->id()) : ""));
            if (conn != nullptr) {
                mark_close(*conn, "callback_exception");
            }
        }
    }
}

void TcpServer::dispatch_on_accept(Connection& conn) {
    if (callbacks_.on_accept) {
        try {
            callbacks_.on_accept(conn);
        } catch (const std::exception&) {
            log(actuator::log::LogLevel::Error,
                "event=error result=error stage=on_accept conn_id=" + std::to_string(conn.id()) +
                    " reason=callback_exception msg=exception");
            mark_close(conn, "callback_exception");
        } catch (...) {
            log(actuator::log::LogLevel::Error,
                "event=error result=error stage=on_accept conn_id=" + std::to_string(conn.id()) +
                    " reason=callback_exception msg=unknown");
            mark_close(conn, "callback_exception");
        }
    }
}

void TcpServer::dispatch_on_data(Connection& conn, std::span<const std::byte> data) {
    if (callbacks_.on_data) {
        try {
            callbacks_.on_data(conn, data);
        } catch (const std::exception&) {
            log(actuator::log::LogLevel::Error,
                "event=error result=error stage=on_data conn_id=" + std::to_string(conn.id()) +
                    " reason=callback_exception msg=exception");
            mark_close(conn, "callback_exception");
        } catch (...) {
            log(actuator::log::LogLevel::Error,
                "event=error result=error stage=on_data conn_id=" + std::to_string(conn.id()) +
                    " reason=callback_exception msg=unknown");
            mark_close(conn, "callback_exception");
        }
    }
}

void TcpServer::dispatch_on_close(Connection& conn, std::string_view reason) {
    if (conn.close_notified_) {
        return;
    }
    conn.close_notified_ = true;
    if (callbacks_.on_close) {
        try {
            callbacks_.on_close(conn, reason);
        } catch (const std::exception&) {
            log(actuator::log::LogLevel::Error,
                "event=error result=error stage=on_close conn_id=" + std::to_string(conn.id()) +
                    " reason=callback_exception msg=exception");
        } catch (...) {
            log(actuator::log::LogLevel::Error,
                "event=error result=error stage=on_close conn_id=" + std::to_string(conn.id()) +
                    " reason=callback_exception msg=unknown");
        }
    }
}
bool TcpServer::create_tls_session_for_connection(Connection& conn) {
    if (tls_ctx_ == nullptr || tls_ctx_->native() == nullptr) {
        return false;
    }
    ERR_clear_error();
    SSL* ssl = SSL_new(tls_ctx_->native());
    if (ssl == nullptr) {
        ERR_clear_error();
        return false;
    }
    BIO* rbio = BIO_new(BIO_s_mem());
    BIO* wbio = BIO_new(BIO_s_mem());
    if (rbio == nullptr || wbio == nullptr) {
        if (rbio != nullptr) {
            BIO_free(rbio);
        }
        if (wbio != nullptr) {
            BIO_free(wbio);
        }
        SSL_free(ssl);
        ERR_clear_error();
        return false;
    }
    SSL_set_bio(ssl, rbio, wbio);  // SSL owns BIOs after this
    SSL_set_accept_state(ssl);
    conn.tls_ = std::make_unique<TlsSession>(ssl, rbio, wbio);
    conn.tls_set_wants(false, false);
    ERR_clear_error();
    return true;
}

void TcpServer::accept_loop() {
    while (true) {
        sockaddr_storage ss{};
        socklen_t slen = sizeof(ss);
        const int raw_fd = ::accept4(listen_fd_.get(), reinterpret_cast<sockaddr*>(&ss), &slen,
                                     SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (raw_fd >= 0) {
            UniqueFd ufd(raw_fd);
            const PeerEndpoint peer = endpoint_from_sockaddr(ss, slen);

            if (connections_.size() >= config_.max_connections) {
                log(actuator::log::LogLevel::Warn,
                    "event=connection_limit result=reject code=LIMIT_EXCEEDED reason=connection_limit peer=" + peer_to_string(peer) +
                        " max_connections=" + std::to_string(config_.max_connections));
                // ufd closes automatically
                continue;
            }

            const uint64_t conn_id = next_conn_id_++;
            const int fd = ufd.get();

            // 先入 map，再 epoll ADD
            auto [it, inserted] = connections_.try_emplace(fd, conn_id, std::move(ufd), peer,
                                                           config_.read_buffer_size, config_.max_write_queue_bytes, *this);
            if (!inserted) {
                log(actuator::log::LogLevel::Error,
                    "event=error result=error stage=accept_insert fd=" + std::to_string(fd) + " msg=duplicate fd");
                continue;
            }

            const uint32_t events = EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR;
            const Status st = add_epoll(fd, events);
            if (!st.ok()) {
                log(actuator::log::LogLevel::Error,
                    "event=error result=error stage=epoll_add_client fd=" + std::to_string(fd) +
                        " ec=" + std::to_string(st.error_code().value()) + " msg=" + st.message());
                connections_.erase(fd);  // rollback: destroys Connection -> closes fd
                continue;
            }

            if (tls_ctx_ != nullptr) {
                if (!create_tls_session_for_connection(it->second)) {
                    log(actuator::log::LogLevel::Error,
                        "event=tls_session result=fail stage=ssl_new conn_id=" + std::to_string(conn_id) +
                            " fd=" + std::to_string(fd) + " code=TLS_SESSION_CREATE_FAILED");
                    del_epoll(fd);
                    connections_.erase(fd);
                    continue;
                }
            }

            log(actuator::log::LogLevel::Info,
                "event=accept result=ok conn_id=" + std::to_string(conn_id) + " fd=" + std::to_string(fd) +
                    " peer=" + peer_to_string(it->second.peer()) +
                    (tls_ctx_ != nullptr ? " tls=enabled" : ""));
            dispatch_on_accept(it->second);
            if (tls_ctx_ != nullptr) {
                Connection* c = find_connection(fd);
                if (c != nullptr && !c->closing()) {
                    drive_tls(*c);
                }
            }
            continue;
        }

        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        const std::error_code ec = errno_ec();
        log(actuator::log::LogLevel::Error,
            "event=error result=error stage=accept ec=" + std::to_string(ec.value()) + " msg=" + ec.message());
        dispatch_on_error(nullptr, "accept", ec);
        break;
    }
}

void TcpServer::read_loop(Connection& conn) {
    while (!conn.closing()) {
        auto buf = conn.read_buffer();
        const ssize_t n = ::recv(conn.fd(), buf.data(), buf.size(), 0);
        if (n > 0) {
            dispatch_on_data(conn, std::span<const std::byte>(buf.data(), static_cast<size_t>(n)));
            if (conn.closing()) {
                break;
            }
            continue;
        }
        if (n == 0) {
            mark_close(conn, "peer_closed");
            break;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        const std::error_code ec = errno_ec();
        dispatch_on_error(&conn, "recv", ec);
        mark_close(conn, "recv_error");
        break;
    }
}

void TcpServer::flush_write_queue(Connection& conn) {
    while (!conn.closing() && conn.has_pending_write()) {
        const auto chunk = conn.pending_write_chunk();
        if (chunk.empty()) {
            conn.clear_write_queue();
            break;
        }
        const ssize_t n = ::send(conn.fd(), chunk.data(), chunk.size(), MSG_NOSIGNAL);
        if (n > 0) {
            conn.advance_write_queue(static_cast<size_t>(n));
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            request_epollout(conn);
            return;
        }
        const std::error_code ec = errno_ec();
        dispatch_on_error(&conn, "send", ec);
        mark_close(conn, "send_error");
        return;
    }

    if (!conn.closing() && !conn.has_pending_write()) {
        const bool keep_out = conn.tls_has_pending_plaintext() || conn.tls_wants_write();
        const uint32_t events =
            EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR | (keep_out ? EPOLLOUT : 0U);
        const Status st = mod_epoll(conn.fd(), events);
        if (!st.ok()) {
            dispatch_on_error(&conn, "epoll_mod_remove_out", st.error_code());
            mark_close(conn, "epoll_error");
        }
    }
}

void TcpServer::update_epoll_by_wants(Connection& conn) {
    if (!epoll_fd_.valid() || conn.closing() || !conn.fd_.valid()) {
        return;
    }
    uint32_t events = EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR;
    const bool need_out = conn.has_pending_write() || conn.tls_has_pending_plaintext() || conn.tls_wants_write();
    if (need_out) {
        events |= EPOLLOUT;
    }
    const Status st = mod_epoll(conn.fd(), events);
    if (!st.ok()) {
        dispatch_on_error(&conn, "epoll_mod", st.error_code());
        mark_close(conn, "epoll_error");
    }
}

void TcpServer::drive_tls(Connection& conn) {
    if (!conn.tls_active() || conn.closing()) {
        return;
    }

    auto drain_wbio = [&](Connection& c) -> bool {
        const Status st = c.tls_drain_wbio_to_write_queue();
        return st.ok() && !c.closing();
    };

    for (int guard = 0; guard < 64 && !conn.closing(); ++guard) {
        TlsSession& tls = *conn.tls_;

        if (tls.state() == TlsState::Handshake) {
            const TlsIoResult hr = tls.handshake();
            conn.tls_set_wants(hr.kind == TlsIoResult::Kind::WantRead, hr.kind == TlsIoResult::Kind::WantWrite);
            if (!drain_wbio(conn)) {
                break;
            }
            if (hr.kind == TlsIoResult::Kind::Ok) {
                if (config_.tls.client_auth == TlsClientAuthMode::Required && !conn.mtls_post_check_done()) {
                    if (!tls.peer_verified()) {
                        log(actuator::log::LogLevel::Warn,
                            "event=tls_client_auth result=fail conn_id=" + std::to_string(conn.id()) +
                                " fd=" + std::to_string(conn.fd()) + " code=TLS_CLIENT_AUTH_FAILED reason=peer_not_verified");
                        mark_close(conn, "tls_client_auth_failed");
                        break;
                    }
                    const std::string peer_identity = tls.peer_identity();
                    conn.set_mtls_preauth(peer_identity);
                    conn.set_mtls_post_check_done();
                    log(actuator::log::LogLevel::Info,
                        "event=tls_client_auth result=ok conn_id=" + std::to_string(conn.id()) +
                            " fd=" + std::to_string(conn.fd()) + " peer_identity=" + peer_identity);
                } else if (!conn.mtls_post_check_done()) {
                    conn.set_mtls_post_check_done();
                }
                continue;
            }
            if (hr.kind == TlsIoResult::Kind::WantRead || hr.kind == TlsIoResult::Kind::WantWrite) {
                break;
            }
            if (hr.kind == TlsIoResult::Kind::Closed) {
                mark_close(conn, "peer_closed");
                break;
            }
            log(actuator::log::LogLevel::Warn,
                "event=tls_handshake result=fail conn_id=" + std::to_string(conn.id()) +
                    " fd=" + std::to_string(conn.fd()) + " code=TLS_HANDSHAKE_FAILED");
            mark_close(conn, "tls_handshake_failed");
            break;
        }

        if (tls.state() == TlsState::Established) {
            if (conn.tls_has_pending_plaintext()) {
                auto& front = conn.tls_pending_plaintext_.front();
                const size_t front_size = front.size();
                const TlsIoResult wr = tls.write_plaintext(
                    std::span<const std::byte>(front.data(), front_size));
                conn.tls_set_wants(wr.kind == TlsIoResult::Kind::WantRead, wr.kind == TlsIoResult::Kind::WantWrite);
                if (!drain_wbio(conn)) {
                    break;
                }
                if (wr.kind == TlsIoResult::Kind::Ok) {
                    if (conn.tls_pending_plain_bytes_ >= front_size) {
                        conn.tls_pending_plain_bytes_ -= front_size;
                    } else {
                        conn.tls_pending_plain_bytes_ = 0;
                    }
                    conn.tls_pending_plaintext_.pop_front();
                    continue;
                }
                if (wr.kind == TlsIoResult::Kind::WantRead || wr.kind == TlsIoResult::Kind::WantWrite) {
                    break;
                }
                conn.clear_tls_pending_plaintext();
                log(actuator::log::LogLevel::Error,
                    "event=tls_error result=error stage=write conn_id=" + std::to_string(conn.id()) +
                        " code=TLS_IO_ERROR");
                dispatch_on_error(&conn, "tls_write", std::error_code());
                mark_close(conn, "tls_io_error");
                break;
            }

            const bool should_read = conn.tls_wants_read() || conn.tls_wants_write() || tls.rbio_pending() > 0;
            if (should_read) {
                while (!conn.closing()) {
                    auto out = conn.read_buffer();
                    const TlsIoResult rr = tls.read_plaintext(
                        std::span<std::byte>(out.data(), out.size()));
                    conn.tls_set_wants(rr.kind == TlsIoResult::Kind::WantRead, rr.kind == TlsIoResult::Kind::WantWrite);
                    if (!drain_wbio(conn)) {
                        break;
                    }
                    if (rr.kind == TlsIoResult::Kind::Ok) {
                        if (rr.bytes > 0) {
                            dispatch_on_data(conn, std::span<const std::byte>(out.data(), rr.bytes));
                            if (conn.closing() || conn_unavailable_after_callback(conn.fd())) {
                                break;
                            }
                        }
                        if (tls.state() != TlsState::Established) {
                            break;
                        }
                        if (tls.rbio_pending() == 0 && !conn.tls_wants_write()) {
                            break;
                        }
                        continue;
                    }
                    if (rr.kind == TlsIoResult::Kind::WantRead || rr.kind == TlsIoResult::Kind::WantWrite) {
                        break;
                    }
                    if (rr.kind == TlsIoResult::Kind::Closed) {
                        mark_close(conn, "peer_closed");
                        break;
                    }
                    log(actuator::log::LogLevel::Error,
                        "event=tls_error result=error stage=read conn_id=" + std::to_string(conn.id()) +
                            " code=TLS_IO_ERROR");
                    dispatch_on_error(&conn, "tls_read", std::error_code());
                    mark_close(conn, "tls_io_error");
                    break;
                }
                if (conn.closing()) {
                    break;
                }
                // Progress only when work can be done now: pending ciphertext or write-driven TLS progress.
                if (conn.tls_wants_write() || (conn.tls_ && conn.tls_->rbio_pending() > 0)) {
                    continue;
                }
                break;
            }

            break;
        }

        break;
    }

    if (!conn.closing()) {
        flush_write_queue(conn);
    }
    if (!conn.closing()) {
        update_epoll_by_wants(conn);
    }
}

void TcpServer::read_or_drive_tls(Connection& conn) {
    if (!conn.tls_active()) {
        read_loop(conn);
        return;
    }

    while (!conn.closing()) {
        auto buf = conn.read_buffer();
        const ssize_t n = ::recv(conn.fd(), buf.data(), buf.size(), 0);
        if (n > 0) {
            if (conn.tls_->rbio_pending() + static_cast<size_t>(n) > config_.max_tls_rbio_bytes) {
                log(actuator::log::LogLevel::Error,
                    "event=tls_error result=error conn_id=" + std::to_string(conn.id()) +
                        " code=TLS_BUFFER_LIMIT stage=rbio");
                mark_close(conn, "tls_buffer_limit");
                return;
            }
            const Status fst = conn.tls_->feed_ciphertext(std::span<const std::byte>(buf.data(), static_cast<size_t>(n)));
            if (!fst.ok()) {
                log(actuator::log::LogLevel::Error,
                    "event=tls_error result=error conn_id=" + std::to_string(conn.id()) +
                        " code=TLS_IO_ERROR stage=rbio_feed");
                mark_close(conn, "tls_io_error");
                return;
            }
            drive_tls(conn);
            if (conn.closing() || conn_unavailable_after_callback(conn.fd())) {
                return;
            }
            continue;
        }
        if (n == 0) {
            mark_close(conn, "peer_closed");
            return;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return;
        }
        if (errno == EINTR) {
            continue;
        }
        const std::error_code ec = errno_ec();
        dispatch_on_error(&conn, "recv", ec);
        mark_close(conn, "recv_error");
        return;
    }
}

void TcpServer::handle_client_event(int fd, uint32_t events) {
    Connection* conn = find_connection(fd);
    if (conn == nullptr || conn->closing()) {
        return;
    }

    if ((events & EPOLLERR) != 0U) {
        int sock_err = 0;
        socklen_t len = sizeof(sock_err);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &sock_err, &len) != 0) {
            sock_err = errno;
        }
        std::error_code ec(sock_err, std::generic_category());
        dispatch_on_error(conn, "epoll_err", ec);
        mark_close(*conn, "error");
        return;
    }

    if (((events & EPOLLIN) != 0U) || ((events & EPOLLRDHUP) != 0U)) {
        read_or_drive_tls(*conn);
        if (conn_unavailable_after_callback(fd)) {
            return;
        }
    }

    conn = find_connection(fd);
    if (conn == nullptr || conn->closing()) {
        return;
    }

    if ((events & EPOLLOUT) != 0U) {
        if (conn->tls_active()) {
            drive_tls(*conn);
        } else {
            flush_write_queue(*conn);
        }
        if (conn_unavailable_after_callback(fd)) {
            return;
        }
    }

    conn = find_connection(fd);
    if (conn == nullptr || conn->closing()) {
        return;
    }

    if ((events & EPOLLHUP) != 0U) {
        if (conn->tls_active()) {
            drive_tls(*conn);
            if (conn_unavailable_after_callback(fd)) {
                return;
            }
            conn = find_connection(fd);
            if (conn == nullptr || conn->closing()) {
                return;
            }
            flush_write_queue(*conn);
            if (conn_unavailable_after_callback(fd)) {
                return;
            }
            conn = find_connection(fd);
            if (conn == nullptr || conn->closing()) {
                return;
            }
            if (!conn->has_pending_write() && !conn->tls_has_pending_plaintext() && !conn->tls_wants_write()) {
                mark_close(*conn, "peer_hup");
            }
        } else {
            if (conn->has_pending_write()) {
                flush_write_queue(*conn);
                if (conn_unavailable_after_callback(fd)) {
                    return;
                }
                conn = find_connection(fd);
                if (conn == nullptr || conn->closing()) {
                    return;
                }
            }
            if (!conn->has_pending_write()) {
                mark_close(*conn, "peer_hup");
            }
        }
    }
}

void TcpServer::cleanup_pending_closes() {
    if (pending_close_fds_.empty()) {
        return;
    }
    std::vector<int> pending;
    pending.swap(pending_close_fds_);

    for (int fd : pending) {
        auto it = connections_.find(fd);
        if (it == connections_.end()) {
            continue;
        }
        Connection& conn = it->second;
        if (!conn.close_notified_) {
            const std::string reason = conn.close_reason().empty() ? "close" : conn.close_reason();
            log(actuator::log::LogLevel::Info,
                "event=close result=ok conn_id=" + std::to_string(conn.id()) + " fd=" + std::to_string(conn.fd()) +
                    " peer=" + peer_to_string(conn.peer()) + " reason=" + reason);
            dispatch_on_close(conn, reason);
        }
        del_epoll(fd);
        connections_.erase(it);  // Connection destructor closes fd
    }
}

void TcpServer::shutdown_internal() {
    if (!running_ && !listen_fd_.valid() && !epoll_fd_.valid() && connections_.empty()) {
        stop_accepting_posts();
        running_ = false;
        return;
    }

    // Phase 1: stop accepting new posts, drain already queued tasks.
    stop_accepting_posts();
    drain_posted_tasks();

    // Phase 2: stop accepting new connections and close existing ones.
    if (listen_fd_.valid()) {
        del_epoll(listen_fd_.get());
        listen_fd_.reset();
    }

    for (auto& [fd, conn] : connections_) {
        if (!conn.closing()) {
            conn.mark_closing("server_stop");
        }
        if (std::find(pending_close_fds_.begin(), pending_close_fds_.end(), fd) == pending_close_fds_.end()) {
            pending_close_fds_.push_back(fd);
        }
    }

    const size_t closed_connections = pending_close_fds_.size();
    cleanup_pending_closes();

    // Phase 3: defensive drain of residual queued tasks (no new business posts accepted).
    drain_posted_tasks();

    if (wakeup_fd_.valid()) {
        del_epoll(wakeup_fd_.get());
        wakeup_fd_.reset();
    }
    if (epoll_fd_.valid()) {
        epoll_fd_.reset();
    }

    if (running_) {
        log(actuator::log::LogLevel::Info,
            "event=shutdown result=ok local_port=" + std::to_string(local_port_) +
                " closed_connections=" + std::to_string(closed_connections));
    }
    running_ = false;
    tls_ctx_.reset();
}

Status TcpServer::poll(int timeout_ms) {
    if (!running_) {
        return Status::NotRunning();
    }

    if (timeout_ms < 0) {
        timeout_ms = config_.poll_timeout_ms;
    }

    std::vector<epoll_event> events(static_cast<size_t>(config_.epoll_max_events));
    const int n = ::epoll_wait(epoll_fd_.get(), events.data(), config_.epoll_max_events, timeout_ms);
    if (n < 0) {
        if (errno == EINTR) {
            cleanup_pending_closes();
            drain_posted_tasks();
            if (stop_requested_.load(std::memory_order_acquire)) {
                shutdown_internal();
            }
            return Status::Ok();
        }
        const std::error_code ec = errno_ec();
        dispatch_on_error(nullptr, "epoll_wait", ec);
        return Status::IoError("epoll_wait failed", ec);
    }

    for (int i = 0; i < n; ++i) {
        const int fd = events[static_cast<size_t>(i)].data.fd;
        const uint32_t ev = events[static_cast<size_t>(i)].events;
        if (wakeup_fd_.valid() && fd == wakeup_fd_.get()) {
            drain_wakeup();
            continue;
        }
        if (listen_fd_.valid() && fd == listen_fd_.get()) {
            accept_loop();
            continue;
        }
        handle_client_event(fd, ev);
    }

    cleanup_pending_closes();
    drain_posted_tasks();

    if (stop_requested_.load(std::memory_order_acquire)) {
        shutdown_internal();
    }
    return Status::Ok();
}

bool TcpServer::running() const noexcept {
    return running_;
}

uint16_t TcpServer::local_port() const noexcept {
    return local_port_;
}

size_t TcpServer::connection_count() const noexcept {
    return connections_.size();
}

}  // namespace actuator::net
