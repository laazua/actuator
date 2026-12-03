#pragma once

#include "command/command_limits.hpp"
#include "command/command_runner.hpp"
#include "common/sha256.hpp"

#include <cstddef>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace actuator::command {

using CommandFingerprint = actuator::common::Sha256Digest;

enum class CommandIdempotencyState : uint8_t {
    InFlight = 1,
    Completed = 2,
};

struct CommandIdempotencyEntry {
    std::string key;
    CommandFingerprint fingerprint{};
    CommandIdempotencyState state = CommandIdempotencyState::InFlight;
    CommandResult completed_result;  // valid when Completed
};

struct ConnectionCommandState {
    using Map = std::unordered_map<std::string, std::shared_ptr<CommandIdempotencyEntry>>;
    using LruList = std::list<std::string>;  // front = most recent completed
    using LruIt = LruList::iterator;

    mutable std::mutex mu;  // protects all fields below
    Map entries;
    LruList completed_lru;
    std::unordered_map<std::string, LruIt> completed_lru_index;
    size_t inflight_count = 0;
    size_t completed_count = 0;
};

struct CommandConfigValidationError {
    std::string field;
    std::string message;
};

enum class DedupAction : uint8_t {
    Hit,        // Completed + same fp
    Conflict,   // existing entry + different fp
    Inflight,   // InFlight + same fp
    CacheFull,  // miss but no completed evictable
    Reserved,   // miss and InFlight inserted
};

struct DedupResolveResult {
    DedupAction action = DedupAction::Conflict;
    CommandResult cached_result;  // valid when Hit
};

struct CommandIdempotencySnapshot {
    size_t entries_size = 0;
    size_t inflight_count = 0;
    size_t completed_count = 0;
    bool has_key = false;
    bool key_is_inflight = false;
    bool key_is_completed = false;
};

[[nodiscard]] std::optional<CommandConfigValidationError> ValidateCommandExecConfig(
    const CommandExecConfig& cfg);

[[nodiscard]] CommandFingerprint ComputeCommandFingerprint(const std::string& command,
                                                          const std::vector<std::string>& args,
                                                          uint32_t timeout_ms);

[[nodiscard]] bool FingerprintEqual(const CommandFingerprint& a, const CommandFingerprint& b) noexcept;

// Atomic APIs (internal locking; caller must NOT hold state.mu).
[[nodiscard]] DedupResolveResult ResolveOrReserve(ConnectionCommandState& state,
                                                  const std::string& key,
                                                  const CommandFingerprint& fp,
                                                  size_t max_entries);

// Idempotent: completes only when entry exists, InFlight, fp matches.
// Takes const ref; copies result while holding lock. Caller must not move/use-after-move result before post.
void CompleteIfInflight(ConnectionCommandState& state, const std::string& key,
                        const CommandFingerprint& fp, const CommandResult& result, size_t max_entries);

// Rollback only when entry exists, InFlight, fp matches.
[[nodiscard]] bool RollbackInflightIfMatch(ConnectionCommandState& state, const std::string& key,
                                           const CommandFingerprint& fp);

// Test-only snapshot (locks internally, returns copies). Do not use in production hot path.
[[nodiscard]] CommandIdempotencySnapshot InspectCommandIdempotencyForTest(const ConnectionCommandState& state,
                                                                          const std::string& key);

}  // namespace actuator::command
