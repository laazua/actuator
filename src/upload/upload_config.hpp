#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>

namespace actuator::upload {

inline constexpr size_t kDefaultMaxChunkBytes = 512u * 1024u;
inline constexpr size_t kDefaultMaxFileSize = 16u * 1024u * 1024u;
inline constexpr size_t kDefaultMaxUploadIdBytes = 128;
inline constexpr size_t kDefaultMaxPathBytes = 512;
inline constexpr size_t kDefaultMaxActiveUploadsPerConn = 4;
inline constexpr size_t kDefaultMaxCommittedRecordsPerConn = 16;
inline constexpr size_t kDefaultWorkerThreads = 2;
inline constexpr size_t kDefaultMaxQueueSize = 64;
inline constexpr size_t kMaxChunkBytesHardLimit = 768u * 1024u;
inline constexpr size_t kMaxFileSizeHardLimit = 256u * 1024u * 1024u;

struct UploadConfig {
    std::filesystem::path upload_root;  // must exist and be a directory
    size_t max_chunk_bytes = kDefaultMaxChunkBytes;
    size_t max_file_size = kDefaultMaxFileSize;
    size_t max_upload_id_bytes = kDefaultMaxUploadIdBytes;
    size_t max_path_bytes = kDefaultMaxPathBytes;
    size_t max_active_uploads_per_conn = kDefaultMaxActiveUploadsPerConn;
    size_t max_committed_records_per_conn = kDefaultMaxCommittedRecordsPerConn;
    size_t worker_threads = kDefaultWorkerThreads;
    size_t max_queue_size = kDefaultMaxQueueSize;
};

struct UploadConfigError {
    std::string field;
    std::string message;
};

[[nodiscard]] std::optional<UploadConfigError> ValidateUploadConfig(const UploadConfig& cfg);
[[nodiscard]] std::optional<std::filesystem::path> ResolveUploadRoot(const std::filesystem::path& root);

}  // namespace actuator::upload