#pragma once

#include "command/command_limits.hpp"
#include "command/command_runner.hpp"
#include "upload/sha256.hpp"

#include <cstddef>
#include <cstdint>
#include <list>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace actuator::command {

using CommandFingerprint = actuator::upload::Sha256Digest;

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

[[nodiscard]] std::optional<CommandConfigValidationError> ValidateCommandExecConfig(
    const CommandExecConfig& cfg);

[[nodiscard]] CommandFingerprint ComputeCommandFingerprint(const std::string& command,
                                                          const std::vector<std::string>& args,
                                                          uint32_t timeout_ms);

[[nodiscard]] bool FingerprintEqual(const CommandFingerprint& a, const CommandFingerprint& b) noexcept;

// LRU / state helpers (poll-thread only)
void TouchCompletedLru(ConnectionCommandState& state, const std::string& key);
void TrimCompletedLru(ConnectionCommandState& state, size_t max_entries);
void RemoveEntry(ConnectionCommandState& state, const std::string& key);
void CompleteEntry(ConnectionCommandState& state, const std::string& key,
                   const CommandFingerprint& fp, CommandResult result, size_t max_entries);

}  // namespace actuator::command