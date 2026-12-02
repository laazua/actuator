#include "log/stderr_logger.hpp"

#include <unistd.h>

#include <cassert>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

class StderrCapture {
public:
    StderrCapture() {
        old_fd_ = ::dup(STDERR_FILENO);
        assert(old_fd_ >= 0);
        int p[2];
        assert(::pipe(p) == 0);
        read_fd_ = p[0];
        write_fd_ = p[1];
        assert(::dup2(write_fd_, STDERR_FILENO) >= 0);
        ::close(write_fd_);
        write_fd_ = -1;
        // read end non-blocking
        int flags = ::fcntl(read_fd_, F_GETFL, 0);
        assert(flags >= 0);
        assert(::fcntl(read_fd_, F_SETFL, flags | O_NONBLOCK) == 0);
    }

    ~StderrCapture() { restore(); }

    void restore() {
        if (old_fd_ >= 0) {
            ::dup2(old_fd_, STDERR_FILENO);
            ::close(old_fd_);
            old_fd_ = -1;
        }
        // keep read_fd_ open for reading
    }

    [[nodiscard]] std::string read_all() {
        // ensure anything written to stderr fd 2 is flushed at fd level (write() is immediate)
        std::string out;
        char buf[4096];
        // give a tiny moment for threads
        for (int i = 0; i < 50; ++i) {
            while (true) {
                const ssize_t n = ::read(read_fd_, buf, sizeof(buf));
                if (n > 0) {
                    out.append(buf, static_cast<size_t>(n));
                    continue;
                }
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    break;
                }
                break;
            }
            if (!out.empty()) {
                // try a bit more for completeness
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return out;
    }

    void close_read() {
        if (read_fd_ >= 0) {
            ::close(read_fd_);
            read_fd_ = -1;
        }
    }

private:
    int old_fd_ = -1;
    int read_fd_ = -1;
    int write_fd_ = -1;
};

bool looks_like_ts_level(std::string_view line) {
    // ts=YYYY-MM-DDTHH:MM:SS.mmmZ level=INFO ...
    if (line.size() < 30) return false;
    if (line.rfind("ts=", 0) != 0) return false;
    if (line.find("T") == std::string::npos) return false;
    if (line.find("Z level=") == std::string::npos) return false;
    // basic digit checks
    const char* p = line.data();
    auto isd = [&](int i) { return i < (int)line.size() && p[i] >= '0' && p[i] <= '9'; };
    return isd(3) && isd(4) && isd(5) && isd(6) && p[7] == '-' && isd(8) && isd(9) && p[10] == '-' &&
           isd(11) && isd(12) && p[13] == 'T' && isd(14) && isd(15) && p[16] == ':' && isd(17) && isd(18) &&
           p[19] == ':' && isd(20) && isd(21) && p[22] == '.' && isd(23) && isd(24) && isd(25) && p[26] == 'Z';
}

void test_formats_timestamp_level_message() {
    StderrCapture cap;
    actuator::log::StderrLogger logger;
    logger.log(actuator::log::LogLevel::Info, "event=test result=ok");
    cap.restore();
    const std::string out = cap.read_all();
    cap.close_read();
    assert(out.find("event=test result=ok") != std::string::npos);
    assert(out.find("level=INFO") != std::string::npos);
    // check line format
    auto nl = out.find('\n');
    assert(nl != std::string::npos);
    std::string line = out.substr(0, nl);
    assert(looks_like_ts_level(line));
}

void test_level_mapping() {
    StderrCapture cap;
    actuator::log::StderrLogger logger;
    logger.log(actuator::log::LogLevel::Debug, "event=d");
    logger.log(actuator::log::LogLevel::Info, "event=i");
    logger.log(actuator::log::LogLevel::Warn, "event=w");
    logger.log(actuator::log::LogLevel::Error, "event=e");
    cap.restore();
    const std::string out = cap.read_all();
    cap.close_read();
    assert(out.find("level=DEBUG event=d") != std::string::npos);
    assert(out.find("level=INFO event=i") != std::string::npos);
    assert(out.find("level=WARN event=w") != std::string::npos);
    assert(out.find("level=ERROR event=e") != std::string::npos);
}

void test_preserves_key_value_message() {
    StderrCapture cap;
    actuator::log::StderrLogger logger;
    const std::string msg = "event=auth_login conn_id=1 request_id=r1 result=ok code=OK";
    logger.log(actuator::log::LogLevel::Info, msg);
    cap.restore();
    const std::string out = cap.read_all();
    cap.close_read();
    assert(out.find(msg) != std::string::npos);
}

void test_thread_safe_no_interleaved_lines() {
    StderrCapture cap;
    actuator::log::StderrLogger logger;
    constexpr int kThreads = 8;
    constexpr int kPerThread = 50;
    std::vector<std::thread> threads;
    threads.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&logger, t] {
            for (int i = 0; i < kPerThread; ++i) {
                logger.log(actuator::log::LogLevel::Info,
                           "event=concurrent t=" + std::to_string(t) + " i=" + std::to_string(i));
            }
        });
    }
    for (auto& th : threads) th.join();
    cap.restore();
    const std::string out = cap.read_all();
    cap.close_read();

    size_t count = 0;
    size_t pos = 0;
    while (pos < out.size()) {
        auto nl = out.find('\n', pos);
        if (nl == std::string::npos) break;
        std::string line = out.substr(pos, nl - pos);
        if (line.find("event=concurrent") != std::string::npos) {
            assert(looks_like_ts_level(line));
            assert(line.find("level=INFO") != std::string::npos);
            ++count;
        }
        pos = nl + 1;
    }
    assert(count == static_cast<size_t>(kThreads * kPerThread));
}

void test_write_error_does_not_throw() {
    // Redirect stderr to a closed fd to force EBADF on write (safe, no SIGPIPE).
    int old_fd = ::dup(STDERR_FILENO);
    assert(old_fd >= 0);
    int devnull = ::open("/dev/null", O_WRONLY);
    assert(devnull >= 0);
    assert(::dup2(devnull, STDERR_FILENO) >= 0);
    ::close(devnull);
    // Now close stderr fd to make write fail with EBADF.
    ::close(STDERR_FILENO);

    actuator::log::StderrLogger logger;
    try {
        logger.log(actuator::log::LogLevel::Error, "event=test_write_fail");
    } catch (...) {
        // restore before asserting
        ::dup2(old_fd, STDERR_FILENO);
        ::close(old_fd);
        assert(false && "log must not throw");
    }

    ::dup2(old_fd, STDERR_FILENO);
    ::close(old_fd);
}

}  // namespace

int main() {
    test_formats_timestamp_level_message();
    test_level_mapping();
    test_preserves_key_value_message();
    test_thread_safe_no_interleaved_lines();
    test_write_error_does_not_throw();
    return 0;
}
