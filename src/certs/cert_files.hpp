#pragma once

#include "certs/cert_errors.hpp"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace actuator::certs {

struct FileToWrite {
    std::filesystem::path path;
    std::string content;
    bool is_private = false;  // 0600 when true, 0644 otherwise
};

// Returns error if any target exists. Does not modify filesystem.
[[nodiscard]] std::optional<CertError> CheckTargetsNotExist(const std::vector<FileToWrite>& files);

// Best-effort ensure directory exists with 0755 for newly created dirs.
[[nodiscard]] std::optional<CertError> EnsureDirectory(const std::filesystem::path& dir);

// Writes files using temp+fsync+rename in the given order. On publish-stage failure,
// returns error with message indicating incomplete publish. On pre-publish failure,
// no target files are modified; temp files are cleaned best-effort.
[[nodiscard]] std::optional<CertError> PublishFilesAtomically(const std::vector<FileToWrite>& files);

}  // namespace actuator::certs
