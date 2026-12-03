#include "net/connection.hpp"

#include "net/tcp_server.hpp"

#include <sys/socket.h>

#include <cerrno>
#include <string>
#include <utility>
#include <vector>

namespace actuator::net {

Connection::Connection(Id id, UniqueFd fd, PeerEndpoint peer, size_t read_buffer_size, size_t max_write_queue_bytes,
                       TcpServer& server)
    : id_(id),
      fd_(std::move(fd)),
      peer_(std::move(peer)),
      server_(&server),
      read_buffer_(read_buffer_size),
      max_write_queue_bytes_(max_write_queue_bytes) {}

Connection::Id Connection::id() const noexcept {
    return id_;
}

int Connection::fd() const noexcept {
    return fd_.get();
}

const PeerEndpoint& Connection::peer() const noexcept {
    return peer_;
}

bool Connection::closed() const noexcept {
    return !fd_.valid() || closing_;
}

Status Connection::send(std::span<const std::byte> data) {
    if (closing_ || !fd_.valid()) {
        return Status::NotRunning();
    }
    if (data.empty()) {
        return Status::Ok();
    }

    const size_t queued = queued_bytes();
    if (queued + data.size() > max_write_queue_bytes_) {
        server_->log(actuator::log::LogLevel::Warn,
                     "event=send_queue_limit result=reject code=LIMIT_EXCEEDED reason=send_queue_limit conn_id=" +
                         std::to_string(id_) + " queued=" + std::to_string(queued) +
                         " limit=" + std::to_string(max_write_queue_bytes_));
        return Status::LimitExceeded("write queue limit exceeded");
    }

    if (!has_pending_write()) {
        const auto* ptr = reinterpret_cast<const char*>(data.data());
        size_t left = data.size();
        while (left > 0) {
            const ssize_t n = ::send(fd_.get(), ptr, left, MSG_NOSIGNAL);
            if (n > 0) {
                ptr += static_cast<size_t>(n);
                left -= static_cast<size_t>(n);
                continue;
            }
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            }
            // fatal
            const std::error_code ec(errno, std::generic_category());
            server_->dispatch_on_error(this, "send", ec);
            server_->mark_close(*this, "send_error");
            return Status::IoError("send failed", ec);
        }
        if (left == 0) {
            return Status::Ok();
        }
        // enqueue remaining
        const auto* begin = reinterpret_cast<const std::byte*>(ptr);
        write_queue_.insert(write_queue_.end(), begin, begin + left);
        server_->request_epollout(*this);
        return Status::Ok();
    }

    // queue not empty: preserve FIFO, append
    write_queue_.insert(write_queue_.end(), data.begin(), data.end());
    server_->request_epollout(*this);
    return Status::Ok();
}

Status Connection::send(std::string_view data) {
    const auto* ptr = reinterpret_cast<const std::byte*>(data.data());
    return send(std::span<const std::byte>(ptr, data.size()));
}

void Connection::close() {
    close("client_close");
}

void Connection::close(std::string_view reason) {
    if (closing_) {
        return;
    }
    if (server_ != nullptr) {
        server_->mark_close(*this, reason);
    } else {
        closing_ = true;
        close_reason_ = std::string(reason);
    }
}

std::any& Connection::context() noexcept {
    return context_;
}

const std::any& Connection::context() const noexcept {
    return context_;
}

bool Connection::closing() const noexcept {
    return closing_;
}

void Connection::mark_closing(std::string_view reason) {
    if (!closing_) {
        closing_ = true;
        close_reason_ = std::string(reason);
    }
}

const std::string& Connection::close_reason() const noexcept {
    return close_reason_;
}

bool Connection::has_pending_write() const noexcept {
    return write_offset_ < write_queue_.size();
}

size_t Connection::queued_bytes() const noexcept {
    if (write_offset_ >= write_queue_.size()) {
        return 0;
    }
    return write_queue_.size() - write_offset_;
}

std::span<std::byte> Connection::read_buffer() noexcept {
    return std::span<std::byte>(read_buffer_.data(), read_buffer_.size());
}

std::span<const std::byte> Connection::pending_write_chunk() const noexcept {
    if (write_offset_ >= write_queue_.size()) {
        return {};
    }
    return std::span<const std::byte>(write_queue_.data() + write_offset_, write_queue_.size() - write_offset_);
}

void Connection::advance_write_queue(size_t n) {
    if (n == 0) {
        return;
    }
    const size_t remaining = queued_bytes();
    const size_t advance = n > remaining ? remaining : n;
    write_offset_ += advance;
    if (write_offset_ >= write_queue_.size()) {
        write_queue_.clear();
        write_offset_ = 0;
        return;
    }
    // compact when head grows large to avoid unbounded growth
    if (write_offset_ > 4096 && write_offset_ * 2 >= write_queue_.size()) {
        std::vector<std::byte> compacted(write_queue_.begin() + static_cast<std::ptrdiff_t>(write_offset_),
                                         write_queue_.end());
        write_queue_.swap(compacted);
        write_offset_ = 0;
    }
}

void Connection::clear_write_queue() {
    write_queue_.clear();
    write_offset_ = 0;
}

}  // namespace actuator::net
