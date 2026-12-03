#pragma once

#include "net/logger.hpp"

#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <thread>

namespace actuator::log {

struct StderrLoggerOptions {
    size_t max_queued_entries = 4096;             // 经验默认值，有证据后可调
    size_t max_queued_bytes = 1u * 1024u * 1024u; // 1MiB，经验默认值
};

class StderrLogger final : public Logger {
public:
    StderrLogger();
    explicit StderrLogger(StderrLoggerOptions options);
    ~StderrLogger() override;

    StderrLogger(const StderrLogger&) = delete;
    StderrLogger& operator=(const StderrLogger&) = delete;

    void log(LogLevel level, std::string_view message) override;

    // 非虚方法：测试/受控场景等待已接受日志及对应 drop 摘要写入尝试完成。
    // 注意：stderr 永久阻塞时 Flush/dtor 可能等待；生产路径不依赖 Flush。
    void Flush() noexcept;

private:
    struct QueueItem {
        std::string line;  // 已格式化，含 '\n'
    };

    void WorkerLoop() noexcept;
    void WriteLineBestEffort(const char* data, size_t len) noexcept;
    std::string FormatLine(LogLevel level, std::string_view message) const;
    std::string FormatDropSummary(uint64_t dropped, uint64_t total_dropped) const;

    StderrLoggerOptions options_;
    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::condition_variable flush_cv_;
    std::deque<QueueItem> queue_;
    size_t queued_bytes_ = 0;
    bool stop_ = false;
    bool worker_exited_ = false;
    uint64_t pending_ = 0;                // 已接受入队且尚未写入尝试完成的普通日志条目数
    uint64_t dropped_total_ = 0;          // 运行期队列满累计丢弃数（不含 stop 后 late log）
    uint64_t dropped_pending_ = 0;        // 尚未生成摘要的丢弃增量
    bool drop_summary_inflight_ = false;  // writer 正在写 drop 摘要，Flush/dtor 必须等待其完成
    std::thread worker_;
};

}  // namespace actuator::log