#include "upload/upload_io.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <exception>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace actuator::upload {
namespace {

struct UniqueFd {
    int fd = -1;
    UniqueFd() = default;
    explicit UniqueFd(int f) : fd(f) {}
    ~UniqueFd() { if (fd >= 0) ::close(fd); }
    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;
    UniqueFd(UniqueFd&& o) noexcept : fd(o.fd) { o.fd = -1; }
    UniqueFd& operator=(UniqueFd&& o) noexcept {
        if (this != &o) { if (fd >= 0) ::close(fd); fd = o.fd; o.fd = -1; }
        return *this;
    }
    [[nodiscard]] bool ok() const { return fd >= 0; }
    void reset() { if (fd >= 0) { ::close(fd); fd = -1; } }
};

bool IsWithinRoot(const std::string& path, const std::string& root_real) {
    if (path == root_real) return true;
    if (root_real.empty()) return false;
    if (path.size() <= root_real.size()) return false;
    if (path.compare(0, root_real.size(), root_real) != 0) return false;
    return path[root_real.size()] == '/';
}

std::optional<std::string> RealpathFd(int fd) {
    std::error_code ec;
    auto c = std::filesystem::canonical(std::filesystem::path("/proc/self/fd/" + std::to_string(fd)), ec);
    if (ec) return std::nullopt;
    return c.string();
}

UploadIoResult Fail(actuator::protocol::ProtocolErrorCode code, std::string stage, std::string reason,
                    uint64_t received = 0, bool committed = false) {
    UploadIoResult r;
    r.ok = false;
    r.code = code;
    r.stage = std::move(stage);
    r.reason = std::move(reason);
    r.received_bytes = received;
    r.committed = committed;
    return r;
}

bool UnlinkTmp(int parent_fd, const std::string& tmp_basename, bool& unlinked) {
    if (::unlinkat(parent_fd, tmp_basename.c_str(), 0) == 0) {
        unlinked = true;
        return true;
    }
    if (errno == ENOENT) {
        unlinked = true;
        return true;
    }
    return false;
}

UploadIoResult DoAbort(const UploadIoTask& task) {
    UploadIoResult r;
    r.ok = true;
    r.code = actuator::protocol::ProtocolErrorCode::Ok;
    r.stage = "abort";
    r.reason = "aborted";
    UniqueFd parent_fd(::open(task.parent_dir_realpath.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    if (!parent_fd.ok()) {
        r.tmp_unlinked = false;
        return r;
    }
    bool unlinked = false;
    UnlinkTmp(parent_fd.fd, task.tmp_basename, unlinked);
    r.tmp_unlinked = unlinked;
    return r;
}

UploadIoResult DoWriteOrCommit(const UploadIoTask& task) {
    UploadIoResult r;
    r.received_bytes = task.offset; // will update

    UniqueFd parent_fd(::open(task.parent_dir_realpath.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    if (!parent_fd.ok()) {
        return Fail(actuator::protocol::ProtocolErrorCode::InternalError, "open_parent", "open_failed");
    }
    auto parent_real = RealpathFd(parent_fd.fd);
    if (!parent_real.has_value() || !IsWithinRoot(*parent_real, task.upload_root_real)) {
        return Fail(actuator::protocol::ProtocolErrorCode::InternalError, "parent_check", "escape");
    }

    const int open_flags = O_WRONLY | O_CLOEXEC | O_NOFOLLOW | (task.offset == 0 ? (O_CREAT | O_EXCL) : 0);
    UniqueFd tmp_fd(::openat(parent_fd.fd, task.tmp_basename.c_str(), open_flags, 0600));
    if (!tmp_fd.ok()) {
        // if offset==0 and exists, maybe stale; try to handle carefully
        if (task.offset == 0 && errno == EEXIST) {
            // remove stale and retry once
            ::unlinkat(parent_fd.fd, task.tmp_basename.c_str(), 0);
            tmp_fd = UniqueFd(::openat(parent_fd.fd, task.tmp_basename.c_str(),
                                       O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_CREAT | O_EXCL, 0600));
        }
        if (!tmp_fd.ok()) {
            return Fail(actuator::protocol::ProtocolErrorCode::InternalError, "open_tmp", "open_failed");
        }
    }

    // write chunk
    const auto* data = reinterpret_cast<const uint8_t*>(task.chunk_bytes.data());
    size_t remaining = task.chunk_bytes.size();
    uint64_t woff = task.offset;
    while (remaining > 0) {
        const ssize_t n = ::pwrite(tmp_fd.fd, data + (task.chunk_bytes.size() - remaining), remaining,
                                   static_cast<off_t>(woff));
        if (n > 0) {
            remaining -= static_cast<size_t>(n);
            woff += static_cast<uint64_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        bool unlinked = false;
        UnlinkTmp(parent_fd.fd, task.tmp_basename, unlinked);
        r.tmp_unlinked = unlinked;
        return Fail(actuator::protocol::ProtocolErrorCode::InternalError, "pwrite", "write_failed");
    }

    r.received_bytes = task.offset + task.chunk_bytes.size();

    if (!task.eof) {
        // close tmp fd (not fsync for perf; eof fsyncs)
        tmp_fd.reset();
        r.ok = true;
        r.code = actuator::protocol::ProtocolErrorCode::Ok;
        r.stage = "write";
        r.reason = "ok";
        r.committed = false;
        return r;
    }

    // commit path
    if (::fsync(tmp_fd.fd) != 0) {
        bool unlinked = false;
        UnlinkTmp(parent_fd.fd, task.tmp_basename, unlinked);
        return Fail(actuator::protocol::ProtocolErrorCode::InternalError, "fsync_tmp", "fsync_failed",
                    r.received_bytes, false);
    }
    tmp_fd.reset();

    // final target check before rename
    struct stat lst {};
    if (::fstatat(parent_fd.fd, task.final_basename.c_str(), &lst, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(lst.st_mode)) {
            bool unlinked = false;
            UnlinkTmp(parent_fd.fd, task.tmp_basename, unlinked);
            auto fr = Fail(actuator::protocol::ProtocolErrorCode::InvalidRequest, "pre_rename_check",
                           "final_not_regular", r.received_bytes, false);
            fr.tmp_unlinked = unlinked;
            return fr;
        }
    } else if (errno != ENOENT) {
        bool unlinked = false;
        UnlinkTmp(parent_fd.fd, task.tmp_basename, unlinked);
        auto fr = Fail(actuator::protocol::ProtocolErrorCode::InternalError, "pre_rename_check", "stat_failed",
                       r.received_bytes, false);
        fr.tmp_unlinked = unlinked;
        return fr;
    }

    if (::renameat(parent_fd.fd, task.tmp_basename.c_str(), parent_fd.fd, task.final_basename.c_str()) != 0) {
        const int err = errno;
        bool unlinked = false;
        UnlinkTmp(parent_fd.fd, task.tmp_basename, unlinked);
        std::string reason = "rename_failed";
        auto code = actuator::protocol::ProtocolErrorCode::InternalError;
        if (err == EXDEV) reason = "exdev";
        else if (err == ENOENT) reason = "rename_enoent";
        else if (err == EACCES || err == EPERM) reason = "rename_perm";
        auto fr = Fail(code, "renameat", reason, r.received_bytes, false);
        fr.tmp_unlinked = unlinked;
        return fr;
    }

    if (::fsync(parent_fd.fd) != 0) {
        // committed but dir fsync failed - warn level handled by caller; still committed
        r.ok = true;
        r.code = actuator::protocol::ProtocolErrorCode::Ok;
        r.stage = "dir_fsync";
        r.reason = "dir_fsync_failed";
        r.committed = true;
        r.received_bytes = task.total_size;
        return r;
    }

    r.ok = true;
    r.code = actuator::protocol::ProtocolErrorCode::Ok;
    r.stage = "commit";
    r.reason = "ok";
    r.committed = true;
    r.received_bytes = task.total_size;
    return r;
}

}  // namespace

UploadIoResult ExecuteUploadIo(const UploadIoTask& task) {
    try {
        if (task.op == UploadIoOp::AbortCleanup) {
            return DoAbort(task);
        }
        return DoWriteOrCommit(task);
    } catch (...) {
        return Fail(actuator::protocol::ProtocolErrorCode::InternalError, "exception", "internal_error");
    }
}

namespace {

void LogCleanup(actuator::log::Logger* logger, actuator::log::LogLevel level, std::string_view msg) {
    if (logger != nullptr) {
        logger->log(level, msg);
    }
}

bool IsHexLower(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

bool IsDigit(char c) {
    return c >= '0' && c <= '9';
}

}  // namespace

bool IsStaleUploadTmpBasename(std::string_view name) {
    // Strict: .actupload_<16hex>_<seq>.tmp
    constexpr std::string_view kPrefix = ".actupload_";
    constexpr std::string_view kSuffix = ".tmp";
    constexpr size_t kHexLen = 16;
    if (name.size() < kPrefix.size() + kHexLen + 2 + kSuffix.size()) {  // '_' + at least 1 digit
        return false;
    }
    if (!name.starts_with(kPrefix)) return false;
    if (!name.ends_with(kSuffix)) return false;

    const size_t hex_start = kPrefix.size();
    for (size_t i = 0; i < kHexLen; ++i) {
        if (!IsHexLower(name[hex_start + i])) return false;
    }
    const size_t uscore = hex_start + kHexLen;
    if (name[uscore] != '_') return false;

    const size_t seq_start = uscore + 1;
    const size_t seq_end = name.size() - kSuffix.size();
    if (seq_start >= seq_end) return false;
    for (size_t i = seq_start; i < seq_end; ++i) {
        if (!IsDigit(name[i])) return false;
    }
    return true;
}

UploadTmpCleanupSummary CleanupStaleUploadTmpFiles(const std::filesystem::path& upload_root_real,
                                                   actuator::log::Logger* logger) {
    UploadTmpCleanupSummary summary;
    try {
        LogCleanup(logger, actuator::log::LogLevel::Info, "event=upload_tmp_cleanup_start component=upload");

        const std::string root = upload_root_real.string();
        UniqueFd root_fd(::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
        if (!root_fd.ok()) {
            LogCleanup(logger, actuator::log::LogLevel::Warn,
                       "event=upload_tmp_cleanup_done result=warn scanned=0 matched=0 deleted=0 failed=0 "
                       "stage=open_root reason=open_failed");
            return summary;
        }

        DIR* dir = ::fdopendir(root_fd.fd);
        if (dir == nullptr) {
            const int saved = errno;
            (void)saved;
            LogCleanup(logger, actuator::log::LogLevel::Warn,
                       "event=upload_tmp_cleanup_done result=warn scanned=0 matched=0 deleted=0 failed=0 "
                       "stage=fdopendir reason=fdopendir_failed");
            return summary;
        }
        // fdopendir took ownership of fd
        root_fd.fd = -1;

        struct DirCloser {
            DIR* d = nullptr;
            ~DirCloser() { if (d != nullptr) ::closedir(d); }
        } dir_closer{dir};

        const int dirfd_val = ::dirfd(dir);
        if (dirfd_val < 0) {
            LogCleanup(logger, actuator::log::LogLevel::Warn,
                       "event=upload_tmp_cleanup_done result=warn scanned=0 matched=0 deleted=0 failed=0 "
                       "stage=dirfd reason=dirfd_failed");
            return summary;
        }

        while (true) {
            errno = 0;
            struct dirent* ent = ::readdir(dir);
            if (ent == nullptr) {
                if (errno != 0) {
                    summary.failed++;  // iteration error; best-effort
                    LogCleanup(logger, actuator::log::LogLevel::Warn,
                               "event=upload_tmp_cleanup_item result=fail stage=iterate reason=readdir_failed");
                }
                break;
            }

            const std::string_view name(ent->d_name);
            if (name == "." || name == "..") continue;
            if (name.find('/') != std::string_view::npos) continue;  // defensive

            ++summary.scanned;
            if (!IsStaleUploadTmpBasename(name)) {
                continue;
            }
            ++summary.matched;

            struct stat st {};
            if (::fstatat(dirfd_val, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
                ++summary.failed;
                LogCleanup(logger, actuator::log::LogLevel::Warn,
                           "event=upload_tmp_cleanup_item result=fail stage=fstatat reason=fstatat_failed tmp_basename=" +
                               std::string(name));
                continue;
            }

            if (S_ISLNK(st.st_mode)) {
                ++summary.failed;
                LogCleanup(logger, actuator::log::LogLevel::Warn,
                           "event=upload_tmp_cleanup_item result=fail stage=type_check reason=symlink tmp_basename=" +
                               std::string(name));
                continue;
            }
            if (!S_ISREG(st.st_mode)) {
                ++summary.failed;
                LogCleanup(logger, actuator::log::LogLevel::Warn,
                           "event=upload_tmp_cleanup_item result=fail stage=type_check reason=not_regular tmp_basename=" +
                               std::string(name));
                continue;
            }

            if (::unlinkat(dirfd_val, ent->d_name, 0) != 0) {
                if (errno == ENOENT) {
                    ++summary.deleted;  // already gone
                } else {
                    ++summary.failed;
                    LogCleanup(logger, actuator::log::LogLevel::Warn,
                               "event=upload_tmp_cleanup_item result=fail stage=unlinkat reason=unlink_failed tmp_basename=" +
                                   std::string(name));
                }
                continue;
            }
            ++summary.deleted;
        }

        const std::string done_msg = "event=upload_tmp_cleanup_done result=" +
                                     std::string(summary.failed == 0 ? "ok" : "warn") +
                                     " scanned=" + std::to_string(summary.scanned) +
                                     " matched=" + std::to_string(summary.matched) +
                                     " deleted=" + std::to_string(summary.deleted) +
                                     " failed=" + std::to_string(summary.failed);
        LogCleanup(logger, summary.failed == 0 ? actuator::log::LogLevel::Info : actuator::log::LogLevel::Warn, done_msg);
        return summary;
    } catch (const std::exception&) {
        ++summary.failed;
        LogCleanup(logger, actuator::log::LogLevel::Error,
                   "event=upload_tmp_cleanup_done result=error scanned=" + std::to_string(summary.scanned) +
                       " matched=" + std::to_string(summary.matched) + " deleted=" + std::to_string(summary.deleted) +
                       " failed=" + std::to_string(summary.failed) + " reason=exception");
        return summary;
    } catch (...) {
        ++summary.failed;
        LogCleanup(logger, actuator::log::LogLevel::Error,
                   "event=upload_tmp_cleanup_done result=error scanned=" + std::to_string(summary.scanned) +
                       " matched=" + std::to_string(summary.matched) + " deleted=" + std::to_string(summary.deleted) +
                       " failed=" + std::to_string(summary.failed) + " reason=exception");
        return summary;
    }
}

}  // namespace actuator::upload