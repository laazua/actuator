#include "log/stderr_logger.hpp"

#include <unistd.h>
#include <fcntl.h>

#include <atomic>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

struct StderrCapture {
    int old_fd{-1};
    int read_fd{-1};

    bool start() {
        int fds[2];
        if (::pipe(fds) != 0) return false;
        read_fd = fds[0];
        int write_fd = fds[1];
        old_fd = ::dup(STDERR_FILENO);
        if (old_fd < 0) {
            ::close(read_fd);
            ::close(write_fd);
            read_fd = -1;
            return false;
        }
        if (::dup2(write_fd, STDERR_FILENO) < 0) {
            ::close(old_fd);
            ::close(read_fd);
            ::close(write_fd);
            old_fd = -1;
            read_fd = -1;
            return false;
        }
        ::close(write_fd);
        int flags = ::fcntl(read_fd, F_GETFL, 0);
        if (flags >= 0) {
            ::fcntl(read_fd, F_SETFL, flags | O_NONBLOCK);
        }
        return true;
    }

    std::string read_available() {
        std::string out;
        char buf[4096];
        for (;;) {
            const ssize_t n = ::read(read_fd, buf, sizeof(buf));
            if (n > 0) {
                out.append(buf, static_cast<size_t>(n));
                continue;
            }
            break;
        }
        return out;
    }

    void restore() {
        if (old_fd >= 0) {
            ::dup2(old_fd, STDERR_FILENO);
            ::close(old_fd);
            old_fd = -1;
        }
    }

    std::string read_all_blocking() {
        restore();
        if (read_fd < 0) return {};
        int flags = ::fcntl(read_fd, F_GETFL, 0);
        if (flags >= 0) {
            ::fcntl(read_fd, F_SETFL, flags & ~O_NONBLOCK);
        }
        std::string out;
        char buf[4096];
        for (;;) {
            const ssize_t n = ::read(read_fd, buf, sizeof(buf));
            if (n > 0) {
                out.append(buf, static_cast<size_t>(n));
                continue;
            }
            break;
        }
        return out;
    }

    ~StderrCapture() {
        restore();
        if (read_fd >= 0) {
            ::close(read_fd);
            read_fd = -1;
        }
    }
};

bool contains(std::string_view hay, std::string_view needle) {
    return hay.find(needle) != std::string_view::npos;
}

bool is_ts_format_ok(const std::string& line) {
    // ts=YYYY-MM-DDTHH:MM:SS.mmmZ level=...
    // 0123456789012345678901234567
    // ts=2026-05-13T12:34:56.789Z
    if (line.size() < 30) return false;
    if (line.rfind("ts=", 0) != 0) return false;
    if (line[7] != '-' || line[10] != '-' || line[13] != 'T' || line[16] != ':' || line[19] != ':' ||
        line[22] != '.' || line[26] != 'Z') {
        return false;
    }
    auto is_digit = [&](size_t idx) { return idx < line.size() && line[idx] >= '0' && line[idx] <= '9'; };
    for (size_t i : {3u, 4u, 5u, 6u, 8u, 9u, 11u, 12u, 14u, 15u, 17u, 18u, 20u, 21u, 23u, 24u, 25u}) {
        if (!is_digit(i)) return false;
    }
    return line.find(" level=") == 27;
}

void test_formats_timestamp_level_message() {
    StderrCapture cap;
    assert(cap.start());
    {
        actuator::log::StderrLogger logger;
        logger.log(actuator::log::LogLevel::Info, "event=test result=ok");
        logger.Flush();
    }
    std::string out = cap.read_all_blocking();
    assert(contains(out, "event=test result=ok"));
    size_t pos = out.find("event=test result=ok");
    assert(pos != std::string::npos);
    size_t line_start = out.rfind('\n', pos);
    line_start = (line_start == std::string::npos) ? 0 : line_start + 1;
    size_t line_end = out.find('\n', pos);
    std::string line = out.substr(line_start, line_end == std::string::npos ? std::string::npos : line_end - line_start);
    assert(is_ts_format_ok(line));
    assert(contains(line, " level=INFO "));
}

void test_level_mapping() {
    StderrCapture cap;
    assert(cap.start());
    {
        actuator::log::StderrLogger logger;
        logger.log(actuator::log::LogLevel::Debug, "event=d");
        logger.log(actuator::log::LogLevel::Info, "event=i");
        logger.log(actuator::log::LogLevel::Warn, "event=w");
        logger.log(actuator::log::LogLevel::Error, "event=e");
        logger.Flush();
    }
    std::string out = cap.read_all_blocking();
    assert(contains(out, "level=DEBUG event=d"));
    assert(contains(out, "level=INFO event=i"));
    assert(contains(out, "level=WARN event=w"));
    assert(contains(out, "level=ERROR event=e"));
}

void test_preserves_key_value_message() {
    StderrCapture cap;
    assert(cap.start());
    {
        actuator::log::StderrLogger logger;
        logger.log(actuator::log::LogLevel::Info, "event=auth_login conn_id=7 request_id=r1 result=ok code=OK");
        logger.Flush();
    }
    std::string out = cap.read_all_blocking();
    assert(contains(out, "event=auth_login conn_id=7 request_id=r1 result=ok code=OK"));
}

void test_thread_safe_no_interleaved_lines() {
    StderrCapture cap;
    assert(cap.start());
    {
        actuator::log::StderrLogger logger;
        std::vector<std::thread> ths;
        for (int t = 0; t < 8; ++t) {
            ths.emplace_back([&logger, t] {
                for (int i = 0; i < 100; ++i) {
                    logger.log(actuator::log::LogLevel::Info,
                               "event=mt tid=" + std::to_string(t) + " i=" + std::to_string(i));
                }
            });
        }
        for (auto& th : ths) th.join();
        logger.Flush();
    }
    std::string out = cap.read_all_blocking();
    size_t count = 0;
    size_t start = 0;
    while (start < out.size()) {
        size_t end = out.find('\n', start);
        if (end == std::string::npos) break;
        std::string line = out.substr(start, end - start);
        if (contains(line, "event=mt")) {
            assert(is_ts_format_ok(line));
            assert(contains(line, " level=INFO "));
            assert(contains(line, " tid="));
            assert(contains(line, " i="));
            ++count;
        }
        start = end + 1;
    }
    assert(count == 800);
}

void test_empty_message() {
    StderrCapture cap;
    assert(cap.start());
    {
        actuator::log::StderrLogger logger;
        logger.log(actuator::log::LogLevel::Info, "");
        logger.Flush();
    }
    std::string out = cap.read_all_blocking();
    bool found = false;
    size_t start = 0;
    while (start < out.size()) {
        size_t end = out.find('\n', start);
        if (end == std::string::npos) break;
        std::string line = out.substr(start, end - start);
        if (is_ts_format_ok(line) && contains(line, "level=INFO")) {
            found = true;
        }
        start = end + 1;
    }
    assert(found);
}

void test_write_error_does_not_throw() {
    int fds[2];
    assert(::pipe(fds) == 0);
    int read_fd = fds[0];
    int write_fd = fds[1];
    ::close(read_fd);  // 读端关闭，write 将 EPIPE
    int old_fd = ::dup(STDERR_FILENO);
    assert(old_fd >= 0);
    assert(::dup2(write_fd, STDERR_FILENO) >= 0);
    ::close(write_fd);

    bool threw = false;
    try {
        actuator::log::StderrLogger logger;
        logger.log(actuator::log::LogLevel::Error, "event=write_error_test");
        logger.log(actuator::log::LogLevel::Info, "event=second");
        logger.Flush();  // writer best-effort 处理写错后应返回
    } catch (...) {
        threw = true;
    }

    ::dup2(old_fd, STDERR_FILENO);
    ::close(old_fd);
    assert(!threw);
}

void test_destructor_drains_pending_logs() {
    StderrCapture cap;
    assert(cap.start());
    {
        actuator::log::StderrLogger logger;
        for (int i = 0; i < 50; ++i) {
            logger.log(actuator::log::LogLevel::Info, "event=drain i=" + std::to_string(i));
        }
        // 不显式 Flush，依赖析构 drain
    }
    std::string out = cap.read_all_blocking();
    int count = 0;
    for (int i = 0; i < 50; ++i) {
        if (contains(out, "event=drain i=" + std::to_string(i))) ++count;
    }
    assert(count == 50);
}

void test_drops_when_queue_full_and_reports() {
    // 将 stderr 重定向到读端不读的 pipe，使 writer 阻塞在 write 上，稳定填满小队列。
    int fds[2];
    assert(::pipe(fds) == 0);
    int read_fd = fds[0];
    int write_fd = fds[1];
    int old_fd = ::dup(STDERR_FILENO);
    assert(old_fd >= 0);
    assert(::dup2(write_fd, STDERR_FILENO) >= 0);
    ::close(write_fd);

    // 读端设为非阻塞，方便 drainer 轮询
    int rflags = ::fcntl(read_fd, F_GETFL, 0);
    if (rflags >= 0) ::fcntl(read_fd, F_SETFL, rflags | O_NONBLOCK);

    std::atomic<bool> reader_stop{false};
    std::string drained;
    std::mutex drained_mu;
    std::thread reader([&] {
        char buf[8192];
        while (!reader_stop.load(std::memory_order_acquire)) {
            const ssize_t n = ::read(read_fd, buf, sizeof(buf));
            if (n > 0) {
                std::lock_guard<std::mutex> lk(drained_mu);
                drained.append(buf, static_cast<size_t>(n));
                continue;
            }
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        for (;;) {
            const ssize_t n = ::read(read_fd, buf, sizeof(buf));
            if (n > 0) {
                std::lock_guard<std::mutex> lk(drained_mu);
                drained.append(buf, static_cast<size_t>(n));
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            break;
        }
    });

    bool ok = true;
    try {
        actuator::log::StderrLoggerOptions opt;
        opt.max_queued_entries = 1;
        opt.max_queued_bytes = 1024 * 1024;
        actuator::log::StderrLogger logger(opt);

        // 大消息：入队后 worker 写入 pipe，pipe 满后阻塞在 write，pending 不减少。
        std::string big(256 * 1024, 'B');
        big = "event=big " + big;
        logger.log(actuator::log::LogLevel::Info, big);

        // 给 writer 时间拿到该消息并阻塞在 write
        std::this_thread::sleep_for(std::chrono::milliseconds(100));

        // 第二条可入队（队列已被 worker 取空），第三条起应触发 drop
        logger.log(actuator::log::LogLevel::Info, "event=second");
        for (int i = 0; i < 200; ++i) {
            logger.log(actuator::log::LogLevel::Info, "event=drop_candidate i=" + std::to_string(i));
        }

        logger.Flush();
        // 额外等待让 drainer 收齐
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    } catch (...) {
        ok = false;
    }

    // logger 已析构：恢复 stderr 关闭 pipe 写端，让 drainer 读到 EOF，避免 EAGAIN final drain 漏读。
    ::dup2(old_fd, STDERR_FILENO);
    ::close(old_fd);
    old_fd = -1;
    reader_stop.store(true, std::memory_order_release);
    if (reader.joinable()) reader.join();
    ::close(read_fd);
    read_fd = -1;

    assert(ok);
    std::string snap;
    {
        std::lock_guard<std::mutex> lk(drained_mu);
        snap = drained;
    }
    assert(contains(snap, "event=log_drop"));
    assert(contains(snap, "reason=queue_full"));
    assert(contains(snap, "result=degraded"));
    assert(contains(snap, "dropped="));
    assert(contains(snap, "total_dropped="));
}

void test_flush_waits_for_drop_summary() {
    int fds[2];
    assert(::pipe(fds) == 0);
    int read_fd = fds[0];
    int write_fd = fds[1];
    int old_fd = ::dup(STDERR_FILENO);
    assert(old_fd >= 0);
    assert(::dup2(write_fd, STDERR_FILENO) >= 0);
    ::close(write_fd);

    int rflags = ::fcntl(read_fd, F_GETFL, 0);
    if (rflags >= 0) ::fcntl(read_fd, F_SETFL, rflags | O_NONBLOCK);

    std::atomic<bool> reader_stop{false};
    std::string drained;
    std::mutex drained_mu;
    std::thread reader([&] {
        char buf[8192];
        while (!reader_stop.load(std::memory_order_acquire)) {
            const ssize_t n = ::read(read_fd, buf, sizeof(buf));
            if (n > 0) {
                std::lock_guard<std::mutex> lk(drained_mu);
                drained.append(buf, static_cast<size_t>(n));
                continue;
            }
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        for (;;) {
            const ssize_t n = ::read(read_fd, buf, sizeof(buf));
            if (n > 0) {
                std::lock_guard<std::mutex> lk(drained_mu);
                drained.append(buf, static_cast<size_t>(n));
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            break;
        }
    });

    {
        actuator::log::StderrLoggerOptions opt;
        opt.max_queued_entries = 1;
        opt.max_queued_bytes = 1024 * 1024;
        actuator::log::StderrLogger logger(opt);

        std::string big(256 * 1024, 'X');
        big = "event=big2 " + big;
        logger.log(actuator::log::LogLevel::Info, big);
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        logger.log(actuator::log::LogLevel::Info, "event=second2");
        for (int i = 0; i < 200; ++i) {
            logger.log(actuator::log::LogLevel::Info, "event=drop2 i=" + std::to_string(i));
        }

        logger.Flush();
        // B1: Flush 返回后 drop 摘要写入尝试已完成；drainer 异步读取 pipe，轮询等待可见。
        std::string snap;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2000);
        bool seen_drop = false;
        while (std::chrono::steady_clock::now() < deadline) {
            {
                std::lock_guard<std::mutex> lk(drained_mu);
                snap = drained;
            }
            if (contains(snap, "event=log_drop")) {
                seen_drop = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        assert(seen_drop);
        assert(contains(snap, "reason=queue_full"));
        // B2: 不含敏感/业务关联 key
        assert(!contains(snap, " request_id="));
        assert(!contains(snap, " conn_id="));
        assert(!contains(snap, " payload="));
        assert(!contains(snap, " auth="));
        assert(!contains(snap, " credential="));
        assert(!contains(snap, " args="));
        assert(!contains(snap, " stdout="));
        assert(!contains(snap, " stderr="));
        assert(!contains(snap, " data_b64="));
    }

    // logger 已析构：恢复 stderr 关闭 pipe 写端，让 drainer 读到 EOF，避免 EAGAIN final drain 漏读。
    ::dup2(old_fd, STDERR_FILENO);
    ::close(old_fd);
    old_fd = -1;
    reader_stop.store(true, std::memory_order_release);
    if (reader.joinable()) reader.join();
    ::close(read_fd);
    read_fd = -1;
}

}  // namespace

int main() {
    test_formats_timestamp_level_message();
    test_level_mapping();
    test_preserves_key_value_message();
    test_thread_safe_no_interleaved_lines();
    test_empty_message();
    test_write_error_does_not_throw();
    test_destructor_drains_pending_logs();
    test_drops_when_queue_full_and_reports();
    test_flush_waits_for_drop_summary();
    std::cout << "stderr_logger_test ok\n";
    return 0;
}