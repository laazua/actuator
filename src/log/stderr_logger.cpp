#include "log/stderr_logger.hpp"

#include <signal.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <exception>
#include <string>
#include <utility>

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

struct UtcTimestamp {
    std::tm tm{};
    int ms = 0;
};

UtcTimestamp NowUtc() noexcept {
    try {
        using namespace std::chrono;
        const auto now = system_clock::now();
        const auto now_ms = duration_cast<milliseconds>(now.time_since_epoch());
        const auto sec_ms = duration_cast<milliseconds>(duration_cast<seconds>(now_ms));
        int ms_part = static_cast<int>((now_ms - sec_ms).count());
        if (ms_part < 0) ms_part = 0;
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
        return {tm_utc, ms_part};
    } catch (...) {
        std::tm tm_utc{};
        tm_utc.tm_year = 70;
        tm_utc.tm_mon = 0;
        tm_utc.tm_mday = 1;
        return {tm_utc, 0};
    }
}

StderrLoggerOptions NormalizeOptions(StderrLoggerOptions opt) {
    if (opt.max_queued_entries == 0) opt.max_queued_entries = 4096;
    if (opt.max_queued_bytes == 0) opt.max_queued_bytes = 1u * 1024u * 1024u;
    return opt;
}

}  // namespace

StderrLogger::StderrLogger() : StderrLogger(StderrLoggerOptions{}) {}

StderrLogger::StderrLogger(StderrLoggerOptions options) : options_(NormalizeOptions(options)) {
    // N2: 构造失败显式抛出，不半初始化降级。
    worker_ = std::thread([this] { WorkerLoop(); });
}

StderrLogger::~StderrLogger() {
    try {
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
        }
        cv_.notify_all();
        if (worker_.joinable()) {
            worker_.join();
        }
    } catch (...) {
        // best-effort: destructor must not throw
    }
}

std::string StderrLogger::FormatLine(LogLevel level, std::string_view message) const {
    const auto ts = NowUtc();
    char prefix[96];
    const int n = std::snprintf(prefix, sizeof(prefix),
                                "ts=%04d-%02d-%02dT%02d:%02d:%02d.%03dZ level=%s ",
                                ts.tm.tm_year + 1900, ts.tm.tm_mon + 1, ts.tm.tm_mday,
                                ts.tm.tm_hour, ts.tm.tm_min, ts.tm.tm_sec, ts.ms,
                                LevelString(level));
    std::string line;
    if (n <= 0) {
        line = "ts=1970-01-01T00:00:00.000Z level=INFO ";
    } else {
        const size_t prefix_len = static_cast<size_t>(n) < sizeof(prefix) ? static_cast<size_t>(n) : sizeof(prefix) - 1;
        line.reserve(prefix_len + message.size() + 1);
        line.append(prefix, prefix_len);
    }
    line.append(message.data(), message.size());
    line.push_back('\n');
    return line;
}

std::string StderrLogger::FormatDropSummary(uint64_t dropped, uint64_t total_dropped) const {
    const auto ts = NowUtc();
    char buf[256];
    const int n = std::snprintf(
        buf, sizeof(buf),
        "ts=%04d-%02d-%02dT%02d:%02d:%02d.%03dZ level=WARN event=log_drop result=degraded reason=queue_full dropped=%llu total_dropped=%llu\n",
        ts.tm.tm_year + 1900, ts.tm.tm_mon + 1, ts.tm.tm_mday,
        ts.tm.tm_hour, ts.tm.tm_min, ts.tm.tm_sec, ts.ms,
        static_cast<unsigned long long>(dropped),
        static_cast<unsigned long long>(total_dropped));
    if (n <= 0) {
        return "ts=1970-01-01T00:00:00.000Z level=WARN event=log_drop result=degraded reason=queue_full dropped=0 total_dropped=0\n";
    }
    const size_t len = static_cast<size_t>(n) < sizeof(buf) ? static_cast<size_t>(n) : sizeof(buf) - 1;
    return std::string(buf, len);
}

void StderrLogger::WriteLineBestEffort(const char* data, size_t len) noexcept {
    try {
        // 避免 stderr 指向已关闭读端的 pipe 时 SIGPIPE 终止进程。
        sigset_t block_set;
        sigset_t old_set;
        bool sigpipe_blocked = false;
        sigemptyset(&block_set);
        sigaddset(&block_set, SIGPIPE);
        if (::pthread_sigmask(SIG_BLOCK, &block_set, &old_set) == 0) {
            sigpipe_blocked = true;
        }

        const char* p = data;
        size_t left = len;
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
            if (w < 0 && errno == EPIPE && sigpipe_blocked) {
                // 清除本线程挂起的 SIGPIPE，避免恢复 mask 后被投递。
                struct timespec ts {};
                sigtimedwait(&block_set, nullptr, &ts);
            }
            break;  // best-effort: do not throw, do not affect business
        }

        if (sigpipe_blocked) {
            ::pthread_sigmask(SIG_SETMASK, &old_set, nullptr);
        }
    } catch (...) {
        // best-effort
    }
}

void StderrLogger::log(LogLevel level, std::string_view message) {
    try {
        std::string line = FormatLine(level, message);
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (stop_) {
                // N1: stop 后 late log best-effort 丢弃，不计入 dropped_total_。
                return;
            }
            const size_t line_bytes = line.size();
            if (queue_.size() >= options_.max_queued_entries ||
                queued_bytes_ + line_bytes > options_.max_queued_bytes) {
                ++dropped_pending_;
                ++dropped_total_;
                cv_.notify_one();
                return;
            }
            queued_bytes_ += line_bytes;
            queue_.push_back(QueueItem{std::move(line)});
            ++pending_;
        }
        cv_.notify_one();
    } catch (...) {
        // best-effort: logging must not throw
    }
}

void StderrLogger::Flush() noexcept {
    try {
        std::unique_lock<std::mutex> lk(mu_);
        flush_cv_.wait(lk, [this] {
            return worker_exited_ ||
                   (pending_ == 0 && queue_.empty() && dropped_pending_ == 0 && !drop_summary_inflight_);
        });
    } catch (...) {
        // best-effort
    }
}

void StderrLogger::WorkerLoop() noexcept {
    try {
        for (;;) {
            std::deque<QueueItem> batch;
            uint64_t drop_n = 0;
            uint64_t drop_total = 0;
            bool emit_drop_summary = false;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_.wait(lk, [this] {
                    return stop_ || !queue_.empty() || (dropped_pending_ > 0 && !drop_summary_inflight_);
                });

                if (dropped_pending_ > 0 && !drop_summary_inflight_) {
                    drop_n = dropped_pending_;
                    drop_total = dropped_total_;
                    dropped_pending_ = 0;
                    drop_summary_inflight_ = true;  // B1: Flush/dtor 必须等待摘要写入尝试完成
                    emit_drop_summary = true;
                }

                while (!queue_.empty()) {
                    auto& front = queue_.front();
                    queued_bytes_ -= front.line.size();
                    batch.push_back(std::move(front));
                    queue_.pop_front();
                }

                if (batch.empty() && !emit_drop_summary && stop_ &&
                    queue_.empty() && dropped_pending_ == 0 && !drop_summary_inflight_) {
                    worker_exited_ = true;
                    flush_cv_.notify_all();
                    break;
                }
            }

            if (emit_drop_summary) {
                const std::string summary = FormatDropSummary(drop_n, drop_total);
                WriteLineBestEffort(summary.data(), summary.size());
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    drop_summary_inflight_ = false;
                    if (pending_ == 0 && queue_.empty() && dropped_pending_ == 0 && !drop_summary_inflight_) {
                        flush_cv_.notify_all();
                    }
                }
                // 摘要写入期间可能累积新的 dropped_pending_，下一轮循环处理。
            }

            for (auto& item : batch) {
                WriteLineBestEffort(item.line.data(), item.line.size());
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    if (pending_ > 0) {
                        --pending_;
                    }
                    if (pending_ == 0 && queue_.empty() && dropped_pending_ == 0 && !drop_summary_inflight_) {
                        flush_cv_.notify_all();
                    }
                }
            }
        }
    } catch (...) {
        // worker must not terminate process; mark exited so Flush can return.
        try {
            std::lock_guard<std::mutex> lk(mu_);
            worker_exited_ = true;
            stop_ = true;
        } catch (...) {
        }
        try {
            flush_cv_.notify_all();
        } catch (...) {
        }
    }
}

}  // namespace actuator::log