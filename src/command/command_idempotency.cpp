#include "command/command_idempotency.hpp"

#include <algorithm>
#include <cstdio>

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

void TouchCompletedLruLocked(ConnectionCommandState& state, const std::string& key) {
    auto it = state.completed_lru_index.find(key);
    if (it == state.completed_lru_index.end()) return;
    state.completed_lru.erase(it->second);
    state.completed_lru.push_front(key);
    it->second = state.completed_lru.begin();
}

void TrimCompletedLruLocked(ConnectionCommandState& state, size_t max_entries) {
    while (state.entries.size() > max_entries && state.completed_count > 0 &&
           !state.completed_lru.empty()) {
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

void CompleteEntryLocked(ConnectionCommandState& state, const std::string& key,
                         const CommandFingerprint& fp, const CommandResult& result, size_t max_entries) {
    auto it = state.entries.find(key);
    if (it == state.entries.end() || !it->second) return;
    auto& entry = *it->second;
    if (entry.state != CommandIdempotencyState::InFlight) return;
    if (!FingerprintEqual(entry.fingerprint, fp)) return;

    entry.state = CommandIdempotencyState::Completed;
    entry.completed_result = result;  // copy under lock
    if (state.inflight_count > 0) --state.inflight_count;
    ++state.completed_count;

    auto lit = state.completed_lru_index.find(key);
    if (lit != state.completed_lru_index.end()) {
        state.completed_lru.erase(lit->second);
        state.completed_lru_index.erase(lit);
    }
    state.completed_lru.push_front(key);
    state.completed_lru_index[key] = state.completed_lru.begin();

    TrimCompletedLruLocked(state, max_entries);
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

DedupResolveResult ResolveOrReserve(ConnectionCommandState& state, const std::string& key,
                                    const CommandFingerprint& fp, size_t max_entries) {
    std::lock_guard<std::mutex> lk(state.mu);
    DedupResolveResult out;

    auto it = state.entries.find(key);
    if (it != state.entries.end() && it->second) {
        const auto& entry = *it->second;
        if (entry.state == CommandIdempotencyState::Completed) {
            if (FingerprintEqual(entry.fingerprint, fp)) {
                TouchCompletedLruLocked(state, key);
                out.action = DedupAction::Hit;
                out.cached_result = entry.completed_result;  // copy under lock
                return out;
            }
            out.action = DedupAction::Conflict;
            return out;
        }
        if (entry.state == CommandIdempotencyState::InFlight) {
            if (FingerprintEqual(entry.fingerprint, fp)) {
                out.action = DedupAction::Inflight;
                return out;
            }
            out.action = DedupAction::Conflict;
            return out;
        }
    }

    // Miss: ensure capacity for one new InFlight
    if (state.entries.size() >= max_entries) {
        TrimCompletedLruLocked(state, max_entries > 0 ? max_entries - 1 : 0);
    }
    if (state.entries.size() >= max_entries) {
        out.action = DedupAction::CacheFull;
        return out;
    }

    auto entry = std::make_shared<CommandIdempotencyEntry>();
    entry->key = key;
    entry->fingerprint = fp;
    entry->state = CommandIdempotencyState::InFlight;
    state.entries.emplace(key, entry);
    ++state.inflight_count;
    out.action = DedupAction::Reserved;
    return out;
}

void CompleteIfInflight(ConnectionCommandState& state, const std::string& key,
                        const CommandFingerprint& fp, const CommandResult& result, size_t max_entries) {
    std::lock_guard<std::mutex> lk(state.mu);
    CompleteEntryLocked(state, key, fp, result, max_entries);
}

bool RollbackInflightIfMatch(ConnectionCommandState& state, const std::string& key,
                             const CommandFingerprint& fp) {
    std::lock_guard<std::mutex> lk(state.mu);
    auto it = state.entries.find(key);
    if (it == state.entries.end() || !it->second) return false;
    if (it->second->state != CommandIdempotencyState::InFlight) return false;
    if (!FingerprintEqual(it->second->fingerprint, fp)) return false;

    if (state.inflight_count > 0) --state.inflight_count;
    state.entries.erase(it);
    return true;
}

CommandIdempotencySnapshot InspectCommandIdempotencyForTest(const ConnectionCommandState& state,
                                                            const std::string& key) {
    std::lock_guard<std::mutex> lk(state.mu);
    CommandIdempotencySnapshot snap;
    snap.entries_size = state.entries.size();
    snap.inflight_count = state.inflight_count;
    snap.completed_count = state.completed_count;
    auto it = state.entries.find(key);
    if (it != state.entries.end() && it->second) {
        snap.has_key = true;
        snap.key_is_inflight = (it->second->state == CommandIdempotencyState::InFlight);
        snap.key_is_completed = (it->second->state == CommandIdempotencyState::Completed);
    }
    return snap;
}

}  // namespace actuator::command
