#pragma once

#include "net/logger.hpp"
#include "protocol/protocol_error.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace actuator::upload {

enum class UploadIoOp : uint8_t {
    WriteChunk = 1,
    CommitChunk = 2,
    AbortCleanup = 3,
};

struct UploadIoTask {
    UploadIoOp op = UploadIoOp::WriteChunk;
    std::string upload_root_real;
    std::string parent_dir_realpath;
    std::string tmp_basename;
    std::string final_basename;
    uint64_t offset = 0;
    std::vector<std::byte> chunk_bytes;  // decoded
    bool eof = false;
    uint64_t total_size = 0;
    // metadata for logs
    uint64_t conn_id = 0;
    std::string request_id;
    std::string upload_id;
    std::string path_hash;
};

struct UploadIoResult {
    bool ok = false;
    actuator::protocol::ProtocolErrorCode code = actuator::protocol::ProtocolErrorCode::InternalError;
    std::string stage;
    std::string reason;  // non-sensitive
    uint64_t received_bytes = 0;
    bool committed = false;
    bool tmp_unlinked = false;
};

[[nodiscard]] UploadIoResult ExecuteUploadIo(const UploadIoTask& task);

struct UploadTmpCleanupSummary {
    size_t scanned = 0;
    size_t matched = 0;
    size_t deleted = 0;
    size_t failed = 0;
};

// Startup-only best-effort cleanup. Scans upload_root_real top-level only.
[[nodiscard]] UploadTmpCleanupSummary CleanupStaleUploadTmpFiles(
    const std::filesystem::path& upload_root_real,
    actuator::log::Logger* logger = nullptr);

// Strict match for F-007 tmp basename: .actupload_<16hex>_<seq>.tmp
[[nodiscard]] bool IsStaleUploadTmpBasename(std::string_view name);

}  // namespace actuator::upload