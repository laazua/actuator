#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "command/command_runner.hpp"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// SYS_close_range from sys/syscall.h when available.

namespace actuator::command {
namespace {

using Clock = std::chrono::steady_clock;

void Log(actuator::log::Logger* logger, actuator::log::LogLevel level, const std::string& msg) {
    if (logger != nullptr) {
        logger->log(level, msg);
    }
}

[[nodiscard]] std::string SafeId(const std::string& id) {
    return id.empty() ? "<empty>" : id;
}

std::mutex g_pending_reap_mu;
std::vector<pid_t> g_pending_reap_pids;

void RegisterPendingReap(pid_t pid) {
    if (pid <= 0) return;
    std::lock_guard<std::mutex> lk(g_pending_reap_mu);
    g_pending_reap_pids.push_back(pid);
}

void ReapPendingChildrenNonBlocking() noexcept {
    std::lock_guard<std::mutex> lk(g_pending_reap_mu);
    if (g_pending_reap_pids.empty()) return;
    size_t w = 0;
    for (size_t i = 0; i < g_pending_reap_pids.size(); ++i) {
        const pid_t pid = g_pending_reap_pids[i];
        int st = 0;
        const pid_t rc = ::waitpid(pid, &st, WNOHANG);
        if (rc == 0) {
            g_pending_reap_pids[w++] = pid;  // still running
        }
        // rc==pid or rc<0 (ECHILD) -> reaped/gone, drop
    }
    g_pending_reap_pids.resize(w);
}

[[nodiscard]] uint64_t ElapsedMs(Clock::time_point start) {
    const auto now = Clock::now();
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - start).count();
    return ms < 0 ? 0 : static_cast<uint64_t>(ms);
}

[[nodiscard]] std::string SanitizeUtf8(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    const auto* p = reinterpret_cast<const unsigned char*>(input.data());
    size_t i = 0;
    const size_t n = input.size();
    while (i < n) {
        unsigned char c = p[i];
        if (c <= 0x7Fu) {
            out.push_back(static_cast<char>(c));
            ++i;
        } else if ((c & 0xE0u) == 0xC0u) {
            if (i + 1 < n) {
                unsigned char c1 = p[i + 1];
                if ((c1 & 0xC0u) == 0x80u && c >= 0xC2u) {
                    out.append(reinterpret_cast<const char*>(p + i), 2);
                    i += 2;
                    continue;
                }
            }
            out.append("\xEF\xBF\xBD");
            ++i;
        } else if ((c & 0xF0u) == 0xE0u) {
            if (i + 2 < n) {
                unsigned char c1 = p[i + 1];
                unsigned char c2 = p[i + 2];
                bool ok = (c1 & 0xC0u) == 0x80u && (c2 & 0xC0u) == 0x80u;
                if (c == 0xE0u) ok = ok && c1 >= 0xA0u;
                if (c == 0xEDu) ok = ok && c1 <= 0x9Fu;
                if (ok) {
                    out.append(reinterpret_cast<const char*>(p + i), 3);
                    i += 3;
                    continue;
                }
            }
            out.append("\xEF\xBF\xBD");
            ++i;
        } else if ((c & 0xF8u) == 0xF0u) {
            if (i + 3 < n) {
                unsigned char c1 = p[i + 1];
                unsigned char c2 = p[i + 2];
                unsigned char c3 = p[i + 3];
                bool ok = (c1 & 0xC0u) == 0x80u && (c2 & 0xC0u) == 0x80u && (c3 & 0xC0u) == 0x80u;
                if (c == 0xF0u) ok = ok && c1 >= 0x90u;
                if (c == 0xF4u) ok = ok && c1 <= 0x8Fu;
                if (ok && c <= 0xF4u) {
                    out.append(reinterpret_cast<const char*>(p + i), 4);
                    i += 4;
                    continue;
                }
            }
            out.append("\xEF\xBF\xBD");
            ++i;
        } else {
            out.append("\xEF\xBF\xBD");
            ++i;
        }
    }
    return out;
}

struct PipePair {
    int read_fd = -1;
    int write_fd = -1;
};

[[nodiscard]] bool CreatePipe(PipePair& p) {
    int fds[2] = {-1, -1};
#if defined(O_CLOEXEC)
    if (::pipe2(fds, O_CLOEXEC) == 0) {
        p.read_fd = fds[0];
        p.write_fd = fds[1];
        return true;
    }
#endif
    if (::pipe(fds) != 0) {
        return false;
    }
    for (int fd : fds) {
        int flags = ::fcntl(fd, F_GETFD);
        if (flags >= 0) {
            (void)::fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
        }
    }
    p.read_fd = fds[0];
    p.write_fd = fds[1];
    return true;
}

void CloseFd(int& fd) noexcept {
    if (fd >= 0) {
        ::close(fd);
        fd = -1;
    }
}

[[nodiscard]] bool SetNonBlocking(int fd) noexcept {
    int flags = ::fcntl(fd, F_GETFL);
    if (flags < 0) return false;
    return ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

[[nodiscard]] int ComputeMaxFdLimit() noexcept {
    long v = ::sysconf(_SC_OPEN_MAX);
    if (v <= 0) {
        v = 1024;
    }
    if (v > 65536) {
        v = 65536;
    }
    return static_cast<int>(v);
}

void CloseInheritedFdsInChild(int max_fd_limit) noexcept {
    // async-signal-safe only
#if defined(__linux__)
#if defined(SYS_close_range)
    // Try close_range first.
    long rc = ::syscall(SYS_close_range, static_cast<unsigned int>(3),
                        static_cast<unsigned int>(~0U), static_cast<unsigned int>(0));
    if (rc == 0) {
        return;
    }
    // fallback on ENOSYS/EINVAL/others
#else
    (void)max_fd_limit;
#endif
#endif
    // bounded fallback: 3..max_fd_limit-1
    for (int fd = 3; fd < max_fd_limit; ++fd) {
        (void)::close(fd);
    }
}

struct OutputBuffer {
    std::string captured;
    bool truncated = false;

    void append(const char* data, size_t n, size_t per_stream_limit, size_t total_limit, size_t other_captured) {
        if (n == 0) return;
        const size_t total_captured = captured.size() + other_captured;
        if (total_captured >= total_limit || captured.size() >= per_stream_limit) {
            truncated = true;
            return;
        }
        size_t allowed_total = total_limit - total_captured;
        size_t allowed_stream = per_stream_limit - captured.size();
        size_t allowed = std::min(n, std::min(allowed_total, allowed_stream));
        if (allowed > 0) {
            captured.append(data, allowed);
        }
        if (allowed < n) {
            truncated = true;
        }
    }
};

[[nodiscard]] CommandResult MakeBaseResult(const CommandRequest& req) {
    CommandResult r;
    r.request_id = req.request_id;
    r.conn_id = req.conn_id;
    r.idempotency_key = req.idempotency_key;
    return r;
}

}  // namespace

CommandResult CommandRunner::Run(const CommandRequest& req, const CommandExecConfig& cfg,
                                 actuator::log::Logger* logger) {
    ReapPendingChildrenNonBlocking();
    CommandResult result = MakeBaseResult(req);
    const auto start = Clock::now();

    // Precompute max fd limit before fork (non-async-signal-safe allowed here).
    const int max_fd_limit = ComputeMaxFdLimit();

    PipePair stdout_pipe;
    PipePair stderr_pipe;
    if (!CreatePipe(stdout_pipe)) {
        result.ok = false;
        result.code = actuator::protocol::ProtocolErrorCode::ExecFailed;
        result.exit_code = -1;
        result.duration_ms = ElapsedMs(start);
        Log(logger, actuator::log::LogLevel::Error,
            "event=command_exec_error conn_id=" + std::to_string(req.conn_id) +
                " request_id=" + SafeId(req.request_id) + " stage=pipe code=EXEC_FAILED");
        return result;
    }
    if (!CreatePipe(stderr_pipe)) {
        CloseFd(stdout_pipe.read_fd);
        CloseFd(stdout_pipe.write_fd);
        result.ok = false;
        result.code = actuator::protocol::ProtocolErrorCode::ExecFailed;
        result.exit_code = -1;
        result.duration_ms = ElapsedMs(start);
        Log(logger, actuator::log::LogLevel::Error,
            "event=command_exec_error conn_id=" + std::to_string(req.conn_id) +
                " request_id=" + SafeId(req.request_id) + " stage=pipe code=EXEC_FAILED");
        return result;
    }

    // Fork-before argv: stable pointer array.
    std::vector<char*> argv;
    argv.reserve(req.args.size() + 2);
    argv.push_back(const_cast<char*>(req.command.c_str()));
    for (const auto& a : req.args) {
        argv.push_back(const_cast<char*>(a.c_str()));
    }
    argv.push_back(nullptr);

    const pid_t pid = ::fork();
    if (pid < 0) {
        CloseFd(stdout_pipe.read_fd);
        CloseFd(stdout_pipe.write_fd);
        CloseFd(stderr_pipe.read_fd);
        CloseFd(stderr_pipe.write_fd);
        result.ok = false;
        result.code = actuator::protocol::ProtocolErrorCode::ExecFailed;
        result.exit_code = -1;
        result.duration_ms = ElapsedMs(start);
        Log(logger, actuator::log::LogLevel::Error,
            "event=command_exec_error conn_id=" + std::to_string(req.conn_id) +
                " request_id=" + SafeId(req.request_id) + " stage=fork code=EXEC_FAILED");
        return result;
    }

    if (pid == 0) {
        // child: async-signal-safe only
        (void)::setpgid(0, 0);

        (void)::dup2(stdout_pipe.write_fd, STDOUT_FILENO);
        (void)::dup2(stderr_pipe.write_fd, STDERR_FILENO);

        // close pipe fds in child; protect std fds in case pipe fd == 1/2
        int pipe_fds[4] = {stdout_pipe.read_fd, stdout_pipe.write_fd, stderr_pipe.read_fd, stderr_pipe.write_fd};
        for (int pfd : pipe_fds) {
            if (pfd >= 0 && pfd != STDOUT_FILENO && pfd != STDERR_FILENO && pfd != STDIN_FILENO) {
                ::close(pfd);
            }
        }

        CloseInheritedFdsInChild(max_fd_limit);

        ::execvp(argv[0], argv.data());
        _exit(127);
    }

    // parent: also setpgid to avoid race before kill(-pgid)
    if (::setpgid(pid, pid) != 0) {
        const int err = errno;
        if (err != EACCES && err != ESRCH && err != EEXIST) {
            // best effort; child also attempts setpgid
        }
    }
    CloseFd(stdout_pipe.write_fd);
    CloseFd(stderr_pipe.write_fd);
    (void)SetNonBlocking(stdout_pipe.read_fd);
    (void)SetNonBlocking(stderr_pipe.read_fd);

    OutputBuffer out_buf;
    OutputBuffer err_buf;
    bool stdout_open = stdout_pipe.read_fd >= 0;
    bool stderr_open = stderr_pipe.read_fd >= 0;
    bool timed_out = false;
    bool child_reaped = false;
    int wait_status = 0;
    pid_t wait_rc = 0;

    auto reap_nonblocking = [&]() {
        if (child_reaped) return;
        const pid_t rc = ::waitpid(pid, &wait_status, WNOHANG);
        if (rc == pid) {
            child_reaped = true;
            wait_rc = rc;
        } else if (rc < 0 && errno == ECHILD) {
            child_reaped = true;
            wait_rc = rc;
        }
    };

    const auto deadline = start + std::chrono::milliseconds(req.timeout_ms);

    auto drain_pipes_once = [&](int poll_timeout_ms) {
        std::array<struct pollfd, 2> pfds{};
        nfds_t nfds = 0;
        if (stdout_open) {
            pfds[nfds].fd = stdout_pipe.read_fd;
            pfds[nfds].events = POLLIN;
            ++nfds;
        }
        if (stderr_open) {
            pfds[nfds].fd = stderr_pipe.read_fd;
            pfds[nfds].events = POLLIN;
            ++nfds;
        }
        if (nfds == 0) {
            if (poll_timeout_ms > 0) {
                ::poll(nullptr, 0, poll_timeout_ms);
            }
            return;
        }

        const int pr = ::poll(pfds.data(), nfds, poll_timeout_ms);
        if (pr < 0) {
            if (errno == EINTR) return;
            return;
        }

        auto handle_fd = [&](int fd, bool& open, OutputBuffer& buf, const OutputBuffer& other) {
            if (!open) return;
            // find revents
            short rev = 0;
            for (nfds_t i = 0; i < nfds; ++i) {
                if (pfds[i].fd == fd) {
                    rev = pfds[i].revents;
                    break;
                }
            }
            if ((rev & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) == 0) {
                return;
            }
            char tmp[4096];
            while (true) {
                const ssize_t n = ::read(fd, tmp, sizeof(tmp));
                if (n > 0) {
                    buf.append(tmp, static_cast<size_t>(n), (fd == stdout_pipe.read_fd) ? cfg.max_stdout_bytes : cfg.max_stderr_bytes,
                               cfg.max_total_output_bytes, other.captured.size());
                    continue;
                }
                if (n == 0) {
                    open = false;
                    CloseFd(fd == stdout_pipe.read_fd ? stdout_pipe.read_fd : stderr_pipe.read_fd);
                    return;
                }
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) return;
                open = false;
                CloseFd(fd == stdout_pipe.read_fd ? stdout_pipe.read_fd : stderr_pipe.read_fd);
                return;
            }
        };

        handle_fd(stdout_pipe.read_fd, stdout_open, out_buf, err_buf);
        handle_fd(stderr_pipe.read_fd, stderr_open, err_buf, out_buf);
    };

    // normal execution loop
    while (true) {
        reap_nonblocking();
        if ((!stdout_open && !stderr_open) && child_reaped) {
            break;
        }

        const auto now = Clock::now();
        if (now >= deadline) {
            timed_out = true;
            break;
        }

        auto remain_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        if (remain_ms < 0) remain_ms = 0;
        int poll_ms = static_cast<int>(std::min<long long>(remain_ms, 50));
        if (stdout_open || stderr_open) {
            drain_pipes_once(poll_ms);
        } else {
            // only waiting for reap
            ::poll(nullptr, 0, poll_ms);
        }
    }

    if (timed_out) {
        // SIGTERM grace
        (void)::kill(-pid, SIGTERM);
        (void)::kill(pid, SIGTERM);
        const auto term_deadline = Clock::now() + std::chrono::milliseconds(cfg.term_grace_ms);
        while (Clock::now() < term_deadline) {
            reap_nonblocking();
            drain_pipes_once(20);
            if (child_reaped && !stdout_open && !stderr_open) break;
            if (child_reaped && (!stdout_open && !stderr_open)) break;
        }

        reap_nonblocking();
        if (!child_reaped) {
            (void)::kill(-pid, SIGKILL);
            (void)::kill(pid, SIGKILL);
        }

        const auto kill_deadline = Clock::now() + std::chrono::milliseconds(cfg.kill_reap_ms);
        while (Clock::now() < kill_deadline) {
            reap_nonblocking();
            drain_pipes_once(20);
            if (child_reaped && !stdout_open && !stderr_open) break;
        }

        // Final bounded drain attempts
        const auto drain_deadline = Clock::now() + std::chrono::milliseconds(cfg.drain_poll_slack_ms);
        while (Clock::now() < drain_deadline && (stdout_open || stderr_open)) {
            drain_pipes_once(10);
        }

        reap_nonblocking();
        if (!child_reaped) {
            // last short waitpid attempts
            for (int i = 0; i < 10 && !child_reaped; ++i) {
                reap_nonblocking();
                if (child_reaped) break;
                ::poll(nullptr, 0, 10);
            }
        }

        CloseFd(stdout_pipe.read_fd);
        CloseFd(stderr_pipe.read_fd);

        result.timed_out = true;
        result.truncated = out_buf.truncated || err_buf.truncated;
        result.stdout_text = SanitizeUtf8(out_buf.captured);
        result.stderr_text = SanitizeUtf8(err_buf.captured);
        result.duration_ms = ElapsedMs(start);
        result.idempotency_key = req.idempotency_key;

        if (!child_reaped) {
            Log(logger, actuator::log::LogLevel::Error,
                "event=command_exec_error conn_id=" + std::to_string(req.conn_id) +
                    " request_id=" + SafeId(req.request_id) + " stage=reap_timeout code=EXEC_FAILED");
            RegisterPendingReap(pid);
            result.ok = false;
            result.code = actuator::protocol::ProtocolErrorCode::ExecFailed;
            result.exit_code = -1;
            return result;
        }

        result.ok = false;
        result.code = actuator::protocol::ProtocolErrorCode::Timeout;
        result.exit_code = -1;
        return result;
    }

    // not timed out: drain remaining output and reap child with bounds
    while (stdout_open || stderr_open) {
        reap_nonblocking();
        drain_pipes_once(20);
        if (child_reaped && !stdout_open && !stderr_open) break;
    }
    CloseFd(stdout_pipe.read_fd);
    CloseFd(stderr_pipe.read_fd);

    if (!child_reaped) {
        const auto wait_deadline = Clock::now() + std::chrono::milliseconds(cfg.kill_reap_ms);
        while (Clock::now() < wait_deadline) {
            reap_nonblocking();
            if (child_reaped) break;
            ::poll(nullptr, 0, 10);
        }
    }
    if (!child_reaped) {
        (void)::kill(-pid, SIGKILL);
        (void)::kill(pid, SIGKILL);
        const auto kill_deadline = Clock::now() + std::chrono::milliseconds(cfg.kill_reap_ms);
        while (Clock::now() < kill_deadline) {
            reap_nonblocking();
            if (child_reaped) break;
            ::poll(nullptr, 0, 10);
        }
    }

    if (!child_reaped) {
        Log(logger, actuator::log::LogLevel::Error,
            "event=command_exec_error conn_id=" + std::to_string(req.conn_id) +
                " request_id=" + SafeId(req.request_id) + " stage=reap_timeout code=EXEC_FAILED");
        RegisterPendingReap(pid);
        result.ok = false;
        result.code = actuator::protocol::ProtocolErrorCode::ExecFailed;
        result.exit_code = -1;
        result.timed_out = false;
        result.truncated = out_buf.truncated || err_buf.truncated;
        result.stdout_text = SanitizeUtf8(out_buf.captured);
        result.stderr_text = SanitizeUtf8(err_buf.captured);
        result.duration_ms = ElapsedMs(start);
        return result;
    }

    result.truncated = out_buf.truncated || err_buf.truncated;
    result.stdout_text = SanitizeUtf8(out_buf.captured);
    result.stderr_text = SanitizeUtf8(err_buf.captured);
    result.duration_ms = ElapsedMs(start);
    result.idempotency_key = req.idempotency_key;

    if (WIFEXITED(wait_status)) {
        const int exit_code = WEXITSTATUS(wait_status);
        if (exit_code == 127) {
            // execvp failure in child: fixed response
            result.ok = true;
            result.code = actuator::protocol::ProtocolErrorCode::Ok;
            result.exit_code = 127;
            result.stdout_text.clear();
            result.stderr_text = "exec failed";
            result.timed_out = false;
            // truncated only if capture happened before? exec failure means no command output; keep false.
            result.truncated = false;
            return result;
        }
        result.ok = true;
        result.code = actuator::protocol::ProtocolErrorCode::Ok;
        result.exit_code = exit_code;
        result.timed_out = false;
        return result;
    }

    if (WIFSIGNALED(wait_status)) {
        result.ok = true;
        result.code = actuator::protocol::ProtocolErrorCode::Ok;
        result.exit_code = -1;
        result.timed_out = false;
        return result;
    }

    result.ok = false;
    result.code = actuator::protocol::ProtocolErrorCode::ExecFailed;
    result.exit_code = -1;
    return result;
}

}  // namespace actuator::command
