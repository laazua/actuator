#include "command/command_idempotency.hpp"

#include <cassert>
#include <string>
#include <thread>
#include <vector>

namespace {

using actuator::command::CommandExecConfig;
using actuator::command::CommandResult;
using actuator::command::CompleteIfInflight;
using actuator::command::ComputeCommandFingerprint;
using actuator::command::ConnectionCommandState;
using actuator::command::DedupAction;
using actuator::command::FingerprintEqual;
using actuator::command::InspectCommandIdempotencyForTest;
using actuator::command::ResolveOrReserve;
using actuator::command::RollbackInflightIfMatch;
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

void test_resolve_or_reserve_and_complete() {
    ConnectionCommandState st;
    auto fp = ComputeCommandFingerprint("/bin/echo", {"a"}, 1000);

    auto r1 = ResolveOrReserve(st, "k1", fp, 32);
    assert(r1.action == DedupAction::Reserved);
    auto s1 = InspectCommandIdempotencyForTest(st, "k1");
    assert(s1.entries_size == 1 && s1.inflight_count == 1 && s1.completed_count == 0);
    assert(s1.has_key && s1.key_is_inflight);

    CompleteIfInflight(st, "k1", fp, MakeResult("r1", "k1"), 32);
    auto s2 = InspectCommandIdempotencyForTest(st, "k1");
    assert(s2.inflight_count == 0 && s2.completed_count == 1);
    assert(s2.key_is_completed);

    auto hit = ResolveOrReserve(st, "k1", fp, 32);
    assert(hit.action == DedupAction::Hit);
    assert(hit.cached_result.request_id == "r1");
    assert(hit.cached_result.stdout_text == "ok");
}

void test_complete_if_inflight_idempotent() {
    ConnectionCommandState st;
    auto fp = ComputeCommandFingerprint("/bin/echo", {"a"}, 1000);
    assert(ResolveOrReserve(st, "k1", fp, 32).action == DedupAction::Reserved);

    CompleteIfInflight(st, "k1", fp, MakeResult("r1", "k1"), 32);
    CompleteIfInflight(st, "k1", fp, MakeResult("r2", "k1"), 32); // idempotent, should not overwrite
    auto snap = InspectCommandIdempotencyForTest(st, "k1");
    assert(snap.completed_count == 1 && snap.inflight_count == 0);
    auto hit = ResolveOrReserve(st, "k1", fp, 32);
    assert(hit.action == DedupAction::Hit);
    assert(hit.cached_result.request_id == "r1"); // first result preserved
}

void test_complete_if_inflight_fp_mismatch_noop() {
    ConnectionCommandState st;
    auto fp = ComputeCommandFingerprint("/bin/echo", {"a"}, 1000);
    auto fp2 = ComputeCommandFingerprint("/bin/echo", {"b"}, 1000);
    assert(ResolveOrReserve(st, "k1", fp, 32).action == DedupAction::Reserved);
    CompleteIfInflight(st, "k1", fp2, MakeResult("r1", "k1"), 32);
    auto snap = InspectCommandIdempotencyForTest(st, "k1");
    assert(snap.key_is_inflight);
    assert(snap.inflight_count == 1 && snap.completed_count == 0);
}

void test_rollback_inflight_if_match() {
    ConnectionCommandState st;
    auto fp = ComputeCommandFingerprint("/bin/echo", {"a"}, 1000);
    auto fp2 = ComputeCommandFingerprint("/bin/echo", {"b"}, 1000);
    assert(ResolveOrReserve(st, "k1", fp, 32).action == DedupAction::Reserved);
    assert(!RollbackInflightIfMatch(st, "k1", fp2)); // fp mismatch
    assert(RollbackInflightIfMatch(st, "k1", fp));
    auto snap = InspectCommandIdempotencyForTest(st, "k1");
    assert(!snap.has_key);
    assert(snap.entries_size == 0 && snap.inflight_count == 0);
}

void test_rollback_does_not_remove_completed() {
    ConnectionCommandState st;
    auto fp = ComputeCommandFingerprint("/bin/echo", {"a"}, 1000);
    assert(ResolveOrReserve(st, "k1", fp, 32).action == DedupAction::Reserved);
    CompleteIfInflight(st, "k1", fp, MakeResult("r1", "k1"), 32);
    assert(!RollbackInflightIfMatch(st, "k1", fp));
    auto snap = InspectCommandIdempotencyForTest(st, "k1");
    assert(snap.key_is_completed);
    assert(snap.completed_count == 1);
}

void test_conflict_and_inflight_actions() {
    ConnectionCommandState st;
    auto fp = ComputeCommandFingerprint("/bin/echo", {"a"}, 1000);
    auto fp2 = ComputeCommandFingerprint("/bin/echo", {"b"}, 1000);
    assert(ResolveOrReserve(st, "k1", fp, 32).action == DedupAction::Reserved);

    auto inflight = ResolveOrReserve(st, "k1", fp, 32);
    assert(inflight.action == DedupAction::Inflight);
    auto conflict = ResolveOrReserve(st, "k1", fp2, 32);
    assert(conflict.action == DedupAction::Conflict);

    CompleteIfInflight(st, "k1", fp, MakeResult("r1", "k1"), 32);
    auto hit = ResolveOrReserve(st, "k1", fp, 32);
    assert(hit.action == DedupAction::Hit);
    auto conflict2 = ResolveOrReserve(st, "k1", fp2, 32);
    assert(conflict2.action == DedupAction::Conflict);
}

void test_cache_full_and_lru_trim() {
    ConnectionCommandState st;
    auto fp1 = ComputeCommandFingerprint("/bin/echo", {"1"}, 1000);
    auto fp2 = ComputeCommandFingerprint("/bin/echo", {"2"}, 1000);
    auto fp3 = ComputeCommandFingerprint("/bin/echo", {"3"}, 1000);

    assert(ResolveOrReserve(st, "k1", fp1, 2).action == DedupAction::Reserved);
    assert(ResolveOrReserve(st, "k2", fp2, 2).action == DedupAction::Reserved);
    auto full = ResolveOrReserve(st, "k3", fp3, 2);
    assert(full.action == DedupAction::CacheFull);

    CompleteIfInflight(st, "k1", fp1, MakeResult("r1", "k1"), 2);
    // k1 completed, k2 inflight; making room for k3 should evict k1
    auto r3 = ResolveOrReserve(st, "k3", fp3, 2);
    assert(r3.action == DedupAction::Reserved);
    auto s1 = InspectCommandIdempotencyForTest(st, "k1");
    assert(!s1.has_key); // evicted
    auto s2 = InspectCommandIdempotencyForTest(st, "k2");
    assert(s2.key_is_inflight);
    auto s3 = InspectCommandIdempotencyForTest(st, "k3");
    assert(s3.key_is_inflight);
}

void test_trim_does_not_remove_inflight() {
    ConnectionCommandState st;
    auto fp = ComputeCommandFingerprint("/bin/sleep", {"1"}, 1000);
    assert(ResolveOrReserve(st, "i1", fp, 1).action == DedupAction::Reserved);
    // cache full because only inflight exists
    auto fp2 = ComputeCommandFingerprint("/bin/sleep", {"2"}, 1000);
    auto r = ResolveOrReserve(st, "i2", fp2, 1);
    assert(r.action == DedupAction::CacheFull);
    auto s = InspectCommandIdempotencyForTest(st, "i1");
    assert(s.entries_size == 1 && s.inflight_count == 1);
}

void test_inspect_for_test_snapshot() {
    ConnectionCommandState st;
    auto fp = ComputeCommandFingerprint("/bin/echo", {"a"}, 1000);
    auto empty = InspectCommandIdempotencyForTest(st, "missing");
    assert(empty.entries_size == 0 && !empty.has_key);
    assert(ResolveOrReserve(st, "k1", fp, 32).action == DedupAction::Reserved);
    auto snap = InspectCommandIdempotencyForTest(st, "k1");
    assert(snap.has_key && snap.key_is_inflight && !snap.key_is_completed);
    assert(snap.entries_size == 1 && snap.inflight_count == 1 && snap.completed_count == 0);
}

void test_concurrent_complete_and_resolve_smoke() {
    ConnectionCommandState st;
    auto fp = ComputeCommandFingerprint("/bin/echo", {"a"}, 1000);
    assert(ResolveOrReserve(st, "k1", fp, 32).action == DedupAction::Reserved);

    std::thread t1([&] {
        for (int i = 0; i < 200; ++i) {
            CompleteIfInflight(st, "k1", fp, MakeResult("r" + std::to_string(i), "k1"), 32);
        }
    });
    std::thread t2([&] {
        for (int i = 0; i < 200; ++i) {
            auto r = ResolveOrReserve(st, "k1", fp, 32);
            assert(r.action == DedupAction::Inflight || r.action == DedupAction::Hit);
        }
    });
    t1.join();
    t2.join();
    auto snap = InspectCommandIdempotencyForTest(st, "k1");
    assert(snap.key_is_completed);
    assert(snap.inflight_count == 0);
    assert(snap.completed_count == 1);
    assert(snap.entries_size == 1);
}

}  // namespace

int main() {
    test_config_validation();
    test_fingerprint();
    test_resolve_or_reserve_and_complete();
    test_complete_if_inflight_idempotent();
    test_complete_if_inflight_fp_mismatch_noop();
    test_rollback_inflight_if_match();
    test_rollback_does_not_remove_completed();
    test_conflict_and_inflight_actions();
    test_cache_full_and_lru_trim();
    test_trim_does_not_remove_inflight();
    test_inspect_for_test_snapshot();
    test_concurrent_complete_and_resolve_smoke();
    return 0;
}
