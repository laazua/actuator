#pragma once

#include <string_view>

namespace actuator::log {

enum class LogLevel {
    Debug,
    Info,
    Warn,
    Error,
};

class Logger {
public:
    virtual ~Logger() = default;
    virtual void log(LogLevel level, std::string_view message) = 0;
};

class NullLogger : public Logger {
public:
    void log(LogLevel /*level*/, std::string_view /*message*/) override {}
};

}  // namespace actuator::log
