#include "upload/upload_config.hpp"

#include <filesystem>
#include <optional>
#include <system_error>

namespace actuator::upload {

std::optional<std::filesystem::path> ResolveUploadRoot(const std::filesystem::path& root) {
    std::error_code ec;
    if (root.empty()) return std::nullopt;
    if (!std::filesystem::exists(root, ec) || ec) return std::nullopt;
    if (!std::filesystem::is_directory(root, ec) || ec) return std::nullopt;
    auto canon = std::filesystem::weakly_canonical(root, ec);
    if (ec) return std::nullopt;
    auto real = std::filesystem::canonical(canon, ec);
    if (ec) return std::nullopt;
    return real;
}

std::optional<UploadConfigError> ValidateUploadConfig(const UploadConfig& cfg) {
    if (cfg.upload_root.empty()) {
        return UploadConfigError{"upload_root", "upload_root must be configured"};
    }
    auto resolved = ResolveUploadRoot(cfg.upload_root);
    if (!resolved.has_value()) {
        return UploadConfigError{"upload_root", "upload_root must be an existing directory"};
    }
    if (cfg.max_chunk_bytes == 0 || cfg.max_chunk_bytes > kMaxChunkBytesHardLimit) {
        return UploadConfigError{"max_chunk_bytes", "invalid max_chunk_bytes"};
    }
    if (cfg.max_file_size < cfg.max_chunk_bytes || cfg.max_file_size > kMaxFileSizeHardLimit) {
        return UploadConfigError{"max_file_size", "invalid max_file_size"};
    }
    if (cfg.max_upload_id_bytes == 0 || cfg.max_upload_id_bytes > 1024) {
        return UploadConfigError{"max_upload_id_bytes", "invalid max_upload_id_bytes"};
    }
    if (cfg.max_path_bytes == 0 || cfg.max_path_bytes > 4096) {
        return UploadConfigError{"max_path_bytes", "invalid max_path_bytes"};
    }
    if (cfg.max_active_uploads_per_conn == 0 || cfg.max_active_uploads_per_conn > 1024) {
        return UploadConfigError{"max_active_uploads_per_conn", "invalid max_active_uploads_per_conn"};
    }
    if (cfg.max_committed_records_per_conn == 0 || cfg.max_committed_records_per_conn > 4096) {
        return UploadConfigError{"max_committed_records_per_conn", "invalid max_committed_records_per_conn"};
    }
    if (cfg.worker_threads == 0 || cfg.worker_threads > 64) {
        return UploadConfigError{"worker_threads", "invalid worker_threads"};
    }
    if (cfg.max_queue_size == 0 || cfg.max_queue_size > 100000) {
        return UploadConfigError{"max_queue_size", "invalid max_queue_size"};
    }
    return std::nullopt;
}

}  // namespace actuator::upload