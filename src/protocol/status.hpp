#pragma once

#include <string>
#include <utility>

namespace actuator::protocol {

enum class StatusCode {
    Ok = 0,
    InvalidArgument,
    LimitExceeded,
    InvalidFrame,
};

class Status {
public:
    Status() = default;

    static Status Ok() {
        return Status{};
    }

    static Status InvalidArgument(std::string message) {
        return Status{StatusCode::InvalidArgument, std::move(message)};
    }

    static Status LimitExceeded(std::string message) {
        return Status{StatusCode::LimitExceeded, std::move(message)};
    }

    static Status InvalidFrame(std::string message) {
        return Status{StatusCode::InvalidFrame, std::move(message)};
    }

    [[nodiscard]] bool ok() const noexcept {
        return code_ == StatusCode::Ok;
    }

    explicit operator bool() const noexcept {
        return ok();
    }

    [[nodiscard]] StatusCode code() const noexcept {
        return code_;
    }

    [[nodiscard]] const std::string& message() const noexcept {
        return message_;
    }

private:
    Status(StatusCode code, std::string message) : code_(code), message_(std::move(message)) {}

    StatusCode code_ = StatusCode::Ok;
    std::string message_;
};

}  // namespace actuator::protocol
