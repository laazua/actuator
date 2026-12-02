#pragma once

#include "upload/upload_config.hpp"

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace actuator::upload {

struct PathValidationResult {
    bool ok = false;
    std::string code;     // INVALID_REQUEST / NOT_FOUND
    std::string field;    // payload.path
    std::string reason;   // internal metadata, not sensitive
    std::string relative_canonical;
    std::string path_hash_hex;
    std::string parent_dir_realpath;
    std::string final_basename;
};

[[nodiscard]] bool IsValidUploadId(std::string_view id, size_t max_bytes);
[[nodiscard]] std::string PathHashHex(std::string_view relative_canonical);
[[nodiscard]] PathValidationResult ValidateAndResolveUploadPath(
    std::string_view raw_path,
    const std::filesystem::path& upload_root_real,
    size_t max_path_bytes);

// Returns empty on success, else error reason.
[[nodiscard]] std::optional<std::string> ValidateUploadId(std::string_view id, size_t max_bytes);

}  // namespace actuator::upload