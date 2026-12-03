#include "command/command_idempotency.hpp"

#include <algorithm>
#include <cstdio>
#include <sstream>

namespace actuator::command {
namespace {

std::string EscapeJsonString(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20u) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

}  // namespace

std::optional<CommandConfigValidationError> ValidateCommandExecConfig(const CommandExecConfig& cfg) {
    if (cfg.max_idempotency_entries_per_conn < 1 || cfg.max_idempotency_entries_per_conn > 128) {
        return CommandConfigValidationError{"max_idempotency_entries_per_conn",
                                            "must be in [1,128]"};
    }
    return std::nullopt;
}

CommandFingerprint ComputeCommandFingerprint(const std::string& command,
                                            const std::vector<std::string>& args,
                                            uint32_t timeout_ms) {
    // Canonical JSON with fixed field order: args, command, timeout_ms
    std::string canon;
    canon.reserve(command.size() + args.size() * 16 + 64);
    canon += "{\"args\":[";
    for (size_t i = 0; i < args.size(); ++i) {
        if (i > 0) canon.push_back(',');
        canon.push_back('"');
        canon += EscapeJsonString(args[i]);
        canon.push_back('"');
    }
    canon += "],\"command\":\"";
    canon += EscapeJsonString(command);
    canon += "\",\"timeout_ms\":";
    canon += std::to_string(timeout_ms);
    canon.push_back('}');
    return actuator::common::Sha256(canon);
}

bool FingerprintEqual(const CommandFingerprint& a, const CommandFingerprint& b) noexcept {
    return a == b;
}

void TouchCompletedLru(ConnectionCommandState& state, const std::string& key) {
    auto it = state.completed_lru_index.find(key);
    if (it == state.completed_lru_index.end()) return;
    state.completed_lru.erase(it->second);
    state.completed_lru.push_front(key);
    it->second = state.completed_lru.begin();
}

void TrimCompletedLru(ConnectionCommandState& state, size_t max_entries) {
    while (state.entries.size() > max_entries && state.completed_count > 0 && !state.completed_lru.empty()) {
        const std::string old = state.completed_lru.back();
        state.completed_lru.pop_back();
        state.completed_lru_index.erase(old);
        auto eit = state.entries.find(old);
        if (eit != state.entries.end()) {
            if (eit->second && eit->second->state == CommandIdempotencyState::Completed &&
                state.completed_count > 0) {
                --state.completed_count;
            } else if (eit->second && eit->second->state == CommandIdempotencyState::InFlight &&
                       state.inflight_count > 0) {
                // should not happen by contract, but keep invariant safe
                --state.inflight_count;
            }
            state.entries.erase(eit);
        } else {
            if (state.completed_count > 0) --state.completed_count;
        }
    }
}

void RemoveEntry(ConnectionCommandState& state, const std::string& key) {
    auto it = state.entries.find(key);
    if (it == state.entries.end()) return;
    if (it->second) {
        if (it->second->state == CommandIdempotencyState::Completed) {
            if (state.completed_count > 0) --state.completed_count;
            auto lit = state.completed_lru_index.find(key);
            if (lit != state.completed_lru_index.end()) {
                state.completed_lru.erase(lit->second);
                state.completed_lru_index.erase(lit);
            }
        } else if (it->second->state == CommandIdempotencyState::InFlight) {
            if (state.inflight_count > 0) --state.inflight_count;
        }
    }
    state.entries.erase(it);
}

void CompleteEntry(ConnectionCommandState& state, const std::string& key,
                   const CommandFingerprint& fp, CommandResult result, size_t max_entries) {
    auto it = state.entries.find(key);
    if (it == state.entries.end() || !it->second) return;
    auto& entry = *it->second;
    if (entry.state != CommandIdempotencyState::InFlight) return;
    if (!FingerprintEqual(entry.fingerprint, fp)) return;

    entry.state = CommandIdempotencyState::Completed;
    entry.completed_result = std::move(result);
    if (state.inflight_count > 0) --state.inflight_count;
    ++state.completed_count;

    // LRU front = most recent completed
    auto lit = state.completed_lru_index.find(key);
    if (lit != state.completed_lru_index.end()) {
        state.completed_lru.erase(lit->second);
        state.completed_lru_index.erase(lit);
    }
    state.completed_lru.push_front(key);
    state.completed_lru_index[key] = state.completed_lru.begin();

    TrimCompletedLru(state, max_entries);
}

}  // namespace actuator::command