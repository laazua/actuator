#include "certs/cert_files.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <random>
#include <string>
#include <system_error>
#include <vector>

namespace actuator::certs {
namespace {

std::optional<CertError> make_io_error(std::string field, std::string message) {
    return CertError{std::move(field), std::move(message)};
}

std::string MakeTempName(const std::filesystem::path& target, uint64_t counter) {
    const auto pid = static_cast<unsigned long long>(::getpid());
    return "." + target.filename().string() + ".tmp." + std::to_string(pid) + "." + std::to_string(counter);
}

bool FsyncFd(int fd) {
    return ::fsync(fd) == 0;
}

bool FsyncDir(const std::filesystem::path& dir) {
    int fd = ::open(dir.c_str(), O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        // best-effort: some filesystems may not support directory fsync
        return false;
    }
    const bool ok = (::fsync(fd) == 0);
    ::close(fd);
    return ok;
}

std::optional<CertError> WriteTempFile(const std::filesystem::path& dir, const FileToWrite& f, uint64_t counter,
                                       std::filesystem::path& out_temp) {
    out_temp = dir / MakeTempName(f.path, counter);
    const mode_t mode = f.is_private ? 0600 : 0644;
    int fd = ::open(out_temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode);
    if (fd < 0) {
        return make_io_error("io", "unable to create temporary file");
    }
    if (f.is_private) {
        (void)::fchmod(fd, 0600);
    }

    const char* data = f.content.data();
    size_t remaining = f.content.size();
    while (remaining > 0) {
        const ssize_t n = ::write(fd, data, remaining);
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            std::error_code ec;
            std::filesystem::remove(out_temp, ec);
            return make_io_error("io", "unable to write temporary file");
        }
        data += static_cast<size_t>(n);
        remaining -= static_cast<size_t>(n);
    }

    if (!FsyncFd(fd)) {
        ::close(fd);
        std::error_code ec;
        std::filesystem::remove(out_temp, ec);
        return make_io_error("io", "unable to fsync temporary file");
    }
    if (::close(fd) != 0) {
        std::error_code ec;
        std::filesystem::remove(out_temp, ec);
        return make_io_error("io", "unable to close temporary file");
    }
    return std::nullopt;
}

}  // namespace

std::optional<CertError> CheckTargetsNotExist(const std::vector<FileToWrite>& files) {
    for (const auto& f : files) {
        std::error_code ec;
        const bool exists = std::filesystem::exists(f.path, ec);
        if (ec) {
            return make_io_error("io", "unable to check target file");
        }
        if (exists) {
            return make_io_error("target", "target file already exists; use --force to overwrite");
        }
    }
    return std::nullopt;
}

std::optional<CertError> EnsureDirectory(const std::filesystem::path& dir) {
    if (dir.empty()) {
        return make_io_error("dir", "output directory is required");
    }
    std::error_code ec;
    const bool existed = std::filesystem::exists(dir, ec);
    if (ec) {
        return make_io_error("dir", "unable to check output directory");
    }
    if (existed) {
        bool is_dir = std::filesystem::is_directory(dir, ec);
        if (ec || !is_dir) {
            return make_io_error("dir", "output path exists but is not a directory");
        }
        return std::nullopt;
    }
    if (!std::filesystem::create_directories(dir, ec) || ec) {
        return make_io_error("dir", "unable to create output directory");
    }
    // Best-effort 0755 for newly created directories.
    std::filesystem::permissions(dir, std::filesystem::perms::owner_all | std::filesystem::perms::group_read |
                                          std::filesystem::perms::group_exec | std::filesystem::perms::others_read |
                                          std::filesystem::perms::others_exec,
                                 std::filesystem::perm_options::replace, ec);
    return std::nullopt;
}

std::optional<CertError> PublishFilesAtomically(const std::vector<FileToWrite>& files) {
    if (files.empty()) {
        return std::nullopt;
    }
    const std::filesystem::path dir = files.front().path.parent_path();
    if (dir.empty()) {
        return make_io_error("dir", "output directory is required");
    }

    struct TempFile {
        std::filesystem::path temp;
        std::filesystem::path target;
    };
    std::vector<TempFile> temps;
    temps.reserve(files.size());

    auto cleanup_temps = [&]() {
        for (const auto& t : temps) {
            std::error_code ec;
            std::filesystem::remove(t.temp, ec);
        }
    };

    // Pre-publish: write all temp files and fsync them.
    for (size_t i = 0; i < files.size(); ++i) {
        std::filesystem::path tmp;
        if (auto err = WriteTempFile(dir, files[i], static_cast<uint64_t>(i), tmp)) {
            cleanup_temps();
            return err;
        }
        temps.push_back({tmp, files[i].path});
    }

    // Publish: fixed order as provided by caller.
    bool any_renamed = false;
    for (const auto& t : temps) {
        std::error_code ec;
        std::filesystem::rename(t.temp, t.target, ec);
        if (ec) {
            cleanup_temps();
            if (any_renamed) {
                return make_io_error(
                    "io", "force publish incomplete, please regenerate/repair target set");
            }
            return make_io_error("io", "unable to publish target file");
        }
        any_renamed = true;
    }

    // Best-effort dir fsync.
    (void)FsyncDir(dir);
    return std::nullopt;
}

}  // namespace actuator::certs
