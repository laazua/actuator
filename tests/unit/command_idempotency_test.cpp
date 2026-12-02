#include "command/command_idempotency.hpp"

#include <cassert>
#include <string>
#include <vector>

namespace {

using actuator::command::CommandExecConfig;
using actuator::command::CommandFingerprint;
using actuator::command::CommandIdempotencyEntry;
using actuator::command::CommandIdempotencyState;
using actuator::command::CommandResult;
using actuator::command::CompleteEntry;
using actuator::command::ComputeCommandFingerprint;
using actuator::command::ConnectionCommandState;
using actuator::command::FingerprintEqual;
using actuator::command::RemoveEntry;
using actuator::command::TouchCompletedLru;
using actuator::command::TrimCompletedLru;
using actuator::command::ValidateCommandExecConfig;

CommandResult MakeResult(const std::string& req_id, const std::string& key = "k1") {
    CommandResult r;
    r.ok = true;
    r.code = actuator::protocol::ProtocolErrorCode::Ok;
    r.exit_code = 0;
    r.stdout_text = "ok";
    r.stderr_text = "";
    r.timed_out = false;
    r.truncated = false;
    r.duration_ms = 1;
    r.request_id = req_id;
    r.conn_id = 1;
    r.idempotency_key = key;
    return r;
}

void test_config_validation() {
    CommandExecConfig cfg;
    assert(cfg.max_idempotency_entries_per_conn == 32);
    assert(!ValidateCommandExecConfig(cfg).has_value());
    cfg.max_idempotency_entries_per_conn = 1;
    assert(!ValidateCommandExecConfig(cfg).has_value());
    cfg.max_idempotency_entries_per_conn = 128;
    assert(!ValidateCommandExecConfig(cfg).has_value());
    cfg.max_idempotency_entries_per_conn = 0;
    assert(ValidateCommandExecConfig(cfg).has_value());
    cfg.max_idempotency_entries_per_conn = 129;
    assert(ValidateCommandExecConfig(cfg).has_value());
}

void test_fingerprint() {
    auto a = ComputeCommandFingerprint("/bin/echo", {"a"}, 1000);
    auto b = ComputeCommandFingerprint("/bin/echo", {"a"}, 1000);
    auto c = ComputeCommandFingerprint("/bin/echo", {"b"}, 1000);
    auto d = ComputeCommandFingerprint("/bin/echo", {"a"}, 2000);
    auto e = ComputeCommandFingerprint("/bin/true", {"a"}, 1000);
    assert(FingerprintEqual(a, b));
    assert(!FingerprintEqual(a, c));
    assert(!FingerprintEqual(a, d));
    assert(!FingerprintEqual(a, e));
}

void test_state_transitions_and_lru() {
    ConnectionCommandState st;
    auto fp = ComputeCommandFingerprint("/bin/echo", {"a"}, 1000);
    auto e1 = std::make_shared<CommandIdempotencyEntry>();
    e1->key = "k1"; e1->fingerprint = fp; e1->state = CommandIdempotencyState::InFlight;
    st.entries["k1"] = e1;
    ++st.inflight_count;
    assert(st.entries.size() == 1 && st.inflight_count == 1 && st.completed_count == 0);

    CompleteEntry(st, "k1", fp, MakeResult("r1", "k1"), 32);
    assert(st.inflight_count == 0 && st.completed_count == 1);
    assert(st.entries["k1"]->state == CommandIdempotencyState::Completed);
    assert(st.completed_lru.front() == "k1");

    TouchCompletedLru(st, "k1");
    assert(st.completed_lru.front() == "k1");

    // Add completed k2, k3 with max 2 -> oldest trimmed
    auto fp2 = ComputeCommandFingerprint("/bin/echo", {"b"}, 1000);
    auto e2 = std::make_shared<CommandIdempotencyEntry>();
    e2->key = "k2"; e2->fingerprint = fp2; e2->state = CommandIdempotencyState::InFlight;
    st.entries["k2"] = e2; ++st.inflight_count;
    CompleteEntry(st, "k2", fp2, MakeResult("r2", "k2"), 2);
    assert(st.completed_count == 2);

    auto fp3 = ComputeCommandFingerprint("/bin/echo", {"c"}, 1000);
    auto e3 = std::make_shared<CommandIdempotencyEntry>();
    e3->key = "k3"; e3->fingerprint = fp3; e3->state = CommandIdempotencyState::InFlight;
    st.entries["k3"] = e3; ++st.inflight_count;
    CompleteEntry(st, "k3", fp3, MakeResult("r3", "k3"), 2);
    assert(st.entries.size() == 2);
    assert(st.completed_count == 2);
    assert(st.entries.find("k1") == st.entries.end()); // oldest evicted
    assert(st.entries.find("k2") != st.entries.end());
    assert(st.entries.find("k3") != st.entries.end());
}

void test_trim_does_not_remove_inflight() {
    ConnectionCommandState st;
    auto fp = ComputeCommandFingerprint("/bin/sleep", {"1"}, 1000);
    auto in1 = std::make_shared<CommandIdempotencyEntry>();
    in1->key = "i1"; in1->fingerprint = fp; in1->state = CommandIdempotencyState::InFlight;
    st.entries["i1"] = in1; ++st.inflight_count;
    auto in2 = std::make_shared<CommandIdempotencyEntry>();
    in2->key = "i2"; in2->fingerprint = fp; in2->state = CommandIdempotencyState::InFlight;
    st.entries["i2"] = in2; ++st.inflight_count;

    TrimCompletedLru(st, 1); // no completed to evict
    assert(st.entries.size() == 2);
    assert(st.inflight_count == 2);
}

void test_cache_full_semantics() {
    ConnectionCommandState st;
    auto fp = ComputeCommandFingerprint("/bin/echo", {"x"}, 1000);
    // Fill with 2 in-flight, max=2 -> cache full, no completed to evict
    auto i1 = std::make_shared<CommandIdempotencyEntry>();
    i1->key = "i1"; i1->fingerprint = fp; i1->state = CommandIdempotencyState::InFlight;
    st.entries["i1"] = i1; ++st.inflight_count;
    auto i2 = std::make_shared<CommandIdempotencyEntry>();
    i2->key = "i2"; i2->fingerprint = fp; i2->state = CommandIdempotencyState::InFlight;
    st.entries["i2"] = i2; ++st.inflight_count;

    const size_t max_entries = 2;
    // simulate miss handling
    if (st.entries.size() >= max_entries) {
        TrimCompletedLru(st, max_entries - 1);
    }
    assert(st.entries.size() >= max_entries); // still full, no completed

    // now complete one -> makes room after trim
    CompleteEntry(st, "i1", fp, MakeResult("r1", "i1"), 2);
    assert(st.completed_count == 1 && st.inflight_count == 1);
    // trim to make room for new miss (max-1=1)
    TrimCompletedLru(st, 1);
    assert(st.entries.size() == 1); // evicted completed i1
    assert(st.inflight_count == 1);
}

void test_submit_fail_rollback() {
    ConnectionCommandState st;
    auto fp = ComputeCommandFingerprint("/bin/echo", {"x"}, 1000);
    auto e = std::make_shared<CommandIdempotencyEntry>();
    e->key = "k"; e->fingerprint = fp; e->state = CommandIdempotencyState::InFlight;
    st.entries["k"] = e; ++st.inflight_count;
    RemoveEntry(st, "k");
    assert(st.entries.empty());
    assert(st.inflight_count == 0);
    assert(st.completed_count == 0);
}

void test_complete_only_matching_inflight() {
    ConnectionCommandState st;
    auto fp = ComputeCommandFingerprint("/bin/echo", {"a"}, 1000);
    auto fp2 = ComputeCommandFingerprint("/bin/echo", {"b"}, 1000);
    auto e = std::make_shared<CommandIdempotencyEntry>();
    e->key = "k"; e->fingerprint = fp; e->state = CommandIdempotencyState::InFlight;
    st.entries["k"] = e; ++st.inflight_count;
    CompleteEntry(st, "k", fp2, MakeResult("r1", "k"), 32); // fp mismatch
    assert(st.entries["k"]->state == CommandIdempotencyState::InFlight);
    assert(st.inflight_count == 1);
    CompleteEntry(st, "k", fp, MakeResult("r1", "k"), 32);
    assert(st.entries["k"]->state == CommandIdempotencyState::Completed);
}

}  // namespace

int main() {
    test_config_validation();
    test_fingerprint();
    test_state_transitions_and_lru();
    test_trim_does_not_remove_inflight();
    test_cache_full_semantics();
    test_submit_fail_rollback();
    test_complete_only_matching_inflight();
    return 0;
}