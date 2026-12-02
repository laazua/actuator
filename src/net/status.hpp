#pragma once

#include <string>
#include <system_error>
#include <utility>

namespace actuator::net {

class Status {
public:
    Status() = default;

    static Status Ok() {
        return Status{};
    }

    static Status InvalidArgument(std::string message) {
        return Status{Kind::InvalidArgument, std::move(message), {}};
    }

    static Status IoError(std::string message, std::error_code ec = {}) {
        return Status{Kind::IoError, std::move(message), ec};
    }

    static Status AlreadyStarted() {
        return Status{Kind::AlreadyStarted, "already started", {}};
    }

    static Status NotRunning() {
        return Status{Kind::NotRunning, "not running", {}};
    }

    static Status LimitExceeded(std::string message) {
        return Status{Kind::LimitExceeded, std::move(message), {}};
    }

    [[nodiscard]] bool ok() const noexcept {
        return kind_ == Kind::Ok;
    }

    explicit operator bool() const noexcept {
        return ok();
    }

    [[nodiscard]] const std::string& message() const noexcept {
        return message_;
    }

    [[nodiscard]] const std::error_code& error_code() const noexcept {
        return ec_;
    }

private:
    enum class Kind {
        Ok,
        InvalidArgument,
        IoError,
        AlreadyStarted,
        NotRunning,
        LimitExceeded,
    };

    Status(Kind kind, std::string message, std::error_code ec)
        : kind_(kind), message_(std::move(message)), ec_(ec) {}

    Kind kind_ = Kind::Ok;
    std::string message_;
    std::error_code ec_;
};

}  // namespace actuator::net
