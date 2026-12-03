#pragma once

#include "common/sha256.hpp"
#include "upload/upload_config.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <list>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace actuator::upload {

enum class UploadSessionState : uint8_t {
    Receiving = 0,
    Committed = 1,
    Failed = 2,
};

struct ChunkDigest {
    uint64_t offset = 0;
    uint32_t size = 0;
    actuator::common::Sha256Digest sha256{};
};

struct UploadSession {
    std::string upload_id;
    std::string relative_canonical;   // internal only, never log raw
    std::string path_hash_hex;        // sha256(relative_canonical)
    std::string parent_dir_realpath;  // validated inside upload_root_real
    std::string final_basename;
    std::string tmp_basename;
    uint64_t total_size = 0;
    uint64_t received_bytes = 0;
    UploadSessionState state = UploadSessionState::Receiving;
    bool committed = false;
    bool in_flight = false;
    bool aborted = false;
    bool cleanup_pending = false;
    std::vector<ChunkDigest> chunks;
};

struct ConnectionUploadState {
    std::unordered_map<std::string, std::shared_ptr<UploadSession>> sessions;
    std::list<std::string> committed_lru;  // front = most recent
    size_t active_receiving = 0;

    [[nodiscard]] UploadSession* Find(const std::string& upload_id) {
        auto it = sessions.find(upload_id);
        return it == sessions.end() ? nullptr : it->second.get();
    }
    [[nodiscard]] const UploadSession* Find(const std::string& upload_id) const {
        auto it = sessions.find(upload_id);
        return it == sessions.end() ? nullptr : it->second.get();
    }

    void TouchCommittedLru(const std::string& upload_id) {
        committed_lru.remove(upload_id);
        committed_lru.push_front(upload_id);
    }

    void TrimCommittedLru(size_t max_committed) {
        while (committed_lru.size() > max_committed) {
            const std::string old = committed_lru.back();
            committed_lru.pop_back();
            auto it = sessions.find(old);
            if (it != sessions.end() && it->second && it->second->state == UploadSessionState::Committed) {
                sessions.erase(it);
            }
        }
    }

    void RemoveSession(const std::string& upload_id) {
        auto it = sessions.find(upload_id);
        if (it == sessions.end()) return;
        if (it->second && it->second->state == UploadSessionState::Receiving && active_receiving > 0) {
            --active_receiving;
        }
        committed_lru.remove(upload_id);
        sessions.erase(it);
    }
};

}  // namespace actuator::upload