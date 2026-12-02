#include "log/stderr_logger.hpp"

#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <exception>
#include <string>
#include <string_view>

namespace actuator::log {
namespace {

const char* LevelString(LogLevel level) noexcept {
    switch (level) {
        case LogLevel::Debug:
            return "DEBUG";
        case LogLevel::Info:
            return "INFO";
        case LogLevel::Warn:
            return "WARN";
        case LogLevel::Error:
            return "ERROR";
    }
    return "INFO";
}

}  // namespace

void StderrLogger::log(LogLevel level, std::string_view message) {
    try {
        using namespace std::chrono;
        const auto now = system_clock::now();
        const auto now_ms = duration_cast<milliseconds>(now.time_since_epoch());
        const auto sec_ms = duration_cast<milliseconds>(duration_cast<seconds>(now_ms));
        const auto ms_part = static_cast<int>((now_ms - sec_ms).count());
        const std::time_t tt = system_clock::to_time_t(now);

        std::tm tm_utc{};
        bool tm_ok = true;
#if defined(_POSIX_THREAD_SAFE_FUNCTIONS) || defined(__linux__)
        if (::gmtime_r(&tt, &tm_utc) == nullptr) {
            tm_ok = false;
        }
#else
        const std::tm* p = std::gmtime(&tt);
        if (p == nullptr) {
            tm_ok = false;
        } else {
            tm_utc = *p;
        }
#endif
        if (!tm_ok) {
            tm_utc = {};
            tm_utc.tm_year = 70;  // 1970
            tm_utc.tm_mon = 0;
            tm_utc.tm_mday = 1;
        }

        char prefix[80];
        const int n = std::snprintf(prefix, sizeof(prefix),
                                    "ts=%04d-%02d-%02dT%02d:%02d:%02d.%03dZ level=%s ",
                                    tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                                    tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec, ms_part < 0 ? 0 : ms_part,
                                    LevelString(level));
        if (n <= 0) {
            return;
        }

        std::string line;
        const size_t prefix_len = static_cast<size_t>(n) < sizeof(prefix) ? static_cast<size_t>(n) : sizeof(prefix) - 1;
        line.reserve(prefix_len + message.size() + 1);
        line.append(prefix, prefix_len);
        line.append(message.data(), message.size());
        line.push_back('\n');

        std::lock_guard<std::mutex> lk(mu_);
        const char* p = line.data();
        size_t left = line.size();
        while (left > 0) {
            const ssize_t w = ::write(STDERR_FILENO, p, left);
            if (w > 0) {
                p += static_cast<size_t>(w);
                left -= static_cast<size_t>(w);
                continue;
            }
            if (w < 0 && errno == EINTR) {
                continue;
            }
            break;  // best-effort: do not throw, do not affect business
        }
    } catch (const std::exception&) {
        // best-effort: logging must not throw
    } catch (...) {
        // best-effort: logging must not throw
    }
}

}  // namespace actuator::log