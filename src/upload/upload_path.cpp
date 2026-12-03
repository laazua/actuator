#include "upload/upload_path.hpp"

#include "common/sha256.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cctype>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace actuator::upload {
namespace {

bool HasControlOrNul(std::string_view s) {
    for (unsigned char c : s) {
        if (c == 0 || c <= 0x1Fu || c == 0x7Fu) return true;
    }
    return false;
}

bool IsAllowedUploadIdChar(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '_' || c == ':' || c == '-';
}

std::optional<std::string> RealpathFd(int fd) {
    std::string proc = "/proc/self/fd/" + std::to_string(fd);
    std::error_code ec;
    auto p = std::filesystem::weakly_canonical(std::filesystem::path(proc), ec);
    if (ec) return std::nullopt;
    // weakly_canonical may not resolve fully; use canonical on /proc path
    auto c = std::filesystem::canonical(std::filesystem::path(proc), ec);
    if (ec) return std::nullopt;
    return c.string();
}

bool IsWithinRoot(const std::string& path, const std::string& root_real) {
    if (path == root_real) return true;
    if (root_real.empty()) return false;
    if (path.size() <= root_real.size()) return false;
    if (path.compare(0, root_real.size(), root_real) != 0) return false;
    return path[root_real.size()] == '/';
}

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
};

}  // namespace

bool IsValidUploadId(std::string_view id, size_t max_bytes) {
    if (id.empty() || id.size() > max_bytes) return false;
    for (char c : id) {
        if (!IsAllowedUploadIdChar(c)) return false;
    }
    return true;
}

std::optional<std::string> ValidateUploadId(std::string_view id, size_t max_bytes) {
    if (id.empty()) return std::string("empty");
    if (id.size() > max_bytes) return std::string("too_long");
    for (unsigned char c : id) {
        if (c <= 0x1Fu || c == 0x7Fu) return std::string("control_char");
        if (c == '/' || c == '\\') return std::string("path_separator");
        if (!IsAllowedUploadIdChar(static_cast<char>(c))) return std::string("invalid_char");
    }
    return std::nullopt;
}

std::string PathHashHex(std::string_view relative_canonical) {
    return actuator::common::Sha256Hex(relative_canonical);
}

PathValidationResult ValidateAndResolveUploadPath(std::string_view raw_path,
                                                  const std::filesystem::path& upload_root_real,
                                                  size_t max_path_bytes) {
    PathValidationResult r;
    r.field = "payload.path";
    r.code = "INVALID_REQUEST";

    if (raw_path.empty()) { r.reason = "empty"; return r; }
    if (raw_path.size() > max_path_bytes) { r.reason = "too_long"; return r; }
    if (HasControlOrNul(raw_path)) { r.reason = "control_char"; return r; }
    if (raw_path.find('\\') != std::string_view::npos) { r.reason = "backslash"; return r; }
    if (!raw_path.empty() && raw_path.front() == '/') { r.reason = "absolute"; return r; }

    // lexical split
    std::vector<std::string> parts;
    size_t i = 0;
    while (i < raw_path.size()) {
        size_t j = raw_path.find('/', i);
        if (j == std::string_view::npos) j = raw_path.size();
        std::string part(raw_path.substr(i, j - i));
        if (part.empty()) { r.reason = "empty_component"; return r; }
        if (part == "." || part == "..") { r.reason = "dot_component"; return r; }
        parts.push_back(std::move(part));
        i = j + 1;
    }
    if (parts.empty()) { r.reason = "empty"; return r; }
    if (parts.size() > 32) { r.reason = "too_deep"; return r; }

    std::string relative;
    for (size_t k = 0; k < parts.size(); ++k) {
        if (k > 0) relative += '/';
        relative += parts[k];
    }
    r.relative_canonical = relative;
    r.path_hash_hex = PathHashHex(relative);
    r.final_basename = parts.back();

    const std::string root_str = upload_root_real.string();
    UniqueFd root_fd(::open(root_str.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    if (!root_fd.ok()) { r.code = "INTERNAL_ERROR"; r.reason = "root_open_failed"; return r; }
    auto root_real_check = RealpathFd(root_fd.fd);
    if (!root_real_check.has_value() || *root_real_check != root_str) {
        r.code = "INTERNAL_ERROR"; r.reason = "root_realpath_failed"; return r;
    }

    // walk parent components
    UniqueFd cur_fd(::open(root_str.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    if (!cur_fd.ok()) { r.code = "INTERNAL_ERROR"; r.reason = "root_open_failed"; return r; }

    for (size_t k = 0; k + 1 < parts.size(); ++k) {
        const std::string& comp = parts[k];
        int next = ::openat(cur_fd.fd, comp.c_str(), O_PATH | O_CLOEXEC | O_NOFOLLOW);
        if (next < 0) {
            if (errno == ENOENT || errno == ENOTDIR) { r.code = "NOT_FOUND"; r.reason = "parent_missing"; return r; }
            r.reason = "parent_open_failed"; return r;
        }
        UniqueFd next_fd(next);
        struct stat st {};
        if (::fstat(next_fd.fd, &st) != 0) { r.reason = "parent_stat_failed"; return r; }
        if (!S_ISDIR(st.st_mode)) { r.code = "NOT_FOUND"; r.reason = "parent_not_dir"; return r; }
        auto real = RealpathFd(next_fd.fd);
        if (!real.has_value() || !IsWithinRoot(*real, root_str)) {
            r.reason = "parent_escape"; return r;
        }
        cur_fd = std::move(next_fd);
    }

    // parent realpath
    auto parent_real = RealpathFd(cur_fd.fd);
    if (!parent_real.has_value() || !IsWithinRoot(*parent_real, root_str)) {
        r.reason = "parent_escape"; return r;
    }
    r.parent_dir_realpath = *parent_real;

    // final component check
    struct stat lst {};
    if (::fstatat(cur_fd.fd, r.final_basename.c_str(), &lst, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISREG(lst.st_mode)) {
            // ok overwrite
        } else {
            r.reason = "final_not_regular"; return r;
        }
    } else {
        if (errno != ENOENT) { r.reason = "final_stat_failed"; return r; }
        // does not exist: ok
    }

    r.ok = true;
    r.code = "OK";
    r.reason = "ok";
    return r;
}

}  // namespace actuator::upload