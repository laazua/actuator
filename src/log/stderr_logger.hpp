#pragma once

#include "net/logger.hpp"

#include <mutex>

namespace actuator::log {

class StderrLogger final : public Logger {
public:
    StderrLogger() = default;
    ~StderrLogger() override = default;

    StderrLogger(const StderrLogger&) = delete;
    StderrLogger& operator=(const StderrLogger&) = delete;

    void log(LogLevel level, std::string_view message) override;

private:
    std::mutex mu_;
};

}  // namespace actuator::log