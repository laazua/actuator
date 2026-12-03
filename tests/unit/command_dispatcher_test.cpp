#include "command/command_dispatcher.hpp"
#include "command/command_idempotency.hpp"

#include "net/tcp_server.hpp"
#include "protocol/protocol_codec.hpp"

#include <atomic>
#include <cassert>
#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace {

using actuator::command::CommandDispatchResult;
using actuator::command::CommandDispatcher;
using actuator::command::CommandExecConfig;
using actuator::command::CommandExecutor;
using actuator::command::CompleteIfInflight;
using actuator::command::ConnectionCommandState;
using actuator::command::DedupAction;
using actuator::command::InspectCommandIdempotencyForTest;
using actuator::command::ResolveOrReserve;
using actuator::net::TcpServer;
using actuator::net::TcpServerConfig;
using actuator::protocol::ProtocolCodec;
using actuator::protocol::ProtocolErrorCode;
using actuator::protocol::Request;

class CaptureLogger : public actuator::log::Logger {
public:
    void log(actuator::log::LogLevel level, std::string_view message) override {
        (void)level;
        std::lock_guard<std::mutex> lk(mu);
        lines.emplace_back(message);
    }
    std::vector<std::string> snapshot() const {
        std::lock_guard<std::mutex> lk(mu);
        return lines;
    }
    mutable std::mutex mu;
    std::vector<std::string> lines;
};

Request MakeReq(const std::string& id, nlohmann::json payload) {
    Request r;
    r.v = 1;
    r.id = id;
    r.type = "command.exec";
    r.payload = std::move(payload);
    return r;
}

bool WaitUntil(const std::function<bool()>& pred, int timeout_ms = 3000) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return pred();
}

void test_reject_missing_command() {
    TcpServerConfig cfg; cfg.bind_address = "127.0.0.1"; cfg.port = 0;
    TcpServer server(cfg);
    CommandExecutor exec;
    ProtocolCodec codec;
    CommandDispatcher disp(server, exec, codec);
    auto r = disp.Dispatch(MakeReq("r1", nlohmann::json::object()), 1, -1);
    assert(r.has_immediate);
    assert(r.immediate_response.code == ProtocolErrorCode::InvalidRequest);
}

void test_reject_unknown_payload_field() {
    TcpServerConfig cfg; cfg.bind_address = "127.0.0.1"; cfg.port = 0;
    TcpServer server(cfg);
    CommandExecutor exec;
    ProtocolCodec codec;
    CommandDispatcher disp(server, exec, codec);
    auto r = disp.Dispatch(MakeReq("r1", nlohmann::json{{"command","/bin/true"},{"evil","x"}}), 1, -1);
    assert(r.has_immediate);
    assert(r.immediate_response.code == ProtocolErrorCode::InvalidRequest);
}

void test_reject_timeout_range_and_type() {
    TcpServerConfig cfg; cfg.bind_address = "127.0.0.1"; cfg.port = 0;
    TcpServer server(cfg);
    CommandExecutor exec;
    ProtocolCodec codec;
    CommandDispatcher disp(server, exec, codec);
    auto bad1 = disp.Dispatch(MakeReq("r1", nlohmann::json{{"command","/bin/true"},{"timeout_ms",0}}), 1, -1);
    assert(bad1.has_immediate && bad1.immediate_response.code == ProtocolErrorCode::InvalidRequest);
    auto bad2 = disp.Dispatch(MakeReq("r2", nlohmann::json{{"command","/bin/true"},{"timeout_ms",true}}), 1, -1);
    assert(bad2.has_immediate && bad2.immediate_response.code == ProtocolErrorCode::InvalidRequest);
    auto bad3 = disp.Dispatch(MakeReq("r3", nlohmann::json{{"command","/bin/true"},{"timeout_ms",3.14}}), 1, -1);
    assert(bad3.has_immediate && bad3.immediate_response.code == ProtocolErrorCode::InvalidRequest);
}

void test_reject_bad_args() {
    TcpServerConfig cfg; cfg.bind_address = "127.0.0.1"; cfg.port = 0;
    TcpServer server(cfg);
    CommandExecutor exec;
    ProtocolCodec codec;
    CommandDispatcher disp(server, exec, codec);
    auto bad = disp.Dispatch(MakeReq("r1", nlohmann::json{{"command","/bin/echo"},{"args",{"ok",""}}}), 1, -1);
    assert(bad.has_immediate && bad.immediate_response.code == ProtocolErrorCode::InvalidRequest);
}

void test_reject_bad_idempotency_key() {
    TcpServerConfig cfg; cfg.bind_address = "127.0.0.1"; cfg.port = 0;
    TcpServer server(cfg);
    CommandExecutor exec;
    ProtocolCodec codec;
    CommandDispatcher disp(server, exec, codec);
    auto bad = disp.Dispatch(MakeReq("r1", nlohmann::json{{"command","/bin/true"},{"idempotency_key",""}}), 1, -1);
    assert(bad.has_immediate && bad.immediate_response.code == ProtocolErrorCode::InvalidRequest);
}

void test_busy_when_queue_full() {
    TcpServerConfig scfg; scfg.bind_address = "127.0.0.1"; scfg.port = 0;
    TcpServer server(scfg);
    CommandExecConfig ecfg;
    ecfg.worker_threads = 1;
    ecfg.max_queue_size = 1;
    CommandExecutor exec(ecfg);
    ProtocolCodec codec;
    CommandDispatcher disp(server, exec, codec, ecfg);

    const bool s1 = exec.submit(actuator::command::CommandRequest{"/bin/sleep", {"2"}, 5000, std::nullopt, "b1", 1},
                                [](actuator::command::CommandResult) {});
    assert(s1);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    const bool s2 = exec.submit(actuator::command::CommandRequest{"/bin/sleep", {"2"}, 5000, std::nullopt, "b2", 1},
                                [](actuator::command::CommandResult) {});
    assert(s2);

    auto r = disp.Dispatch(MakeReq("r1", nlohmann::json{{"command","/bin/true"}}), 1, -1);
    assert(r.has_immediate);
    assert(r.immediate_response.code == ProtocolErrorCode::Busy);
    exec.stop();
}

void test_policy_reject_forbidden_no_side_effect() {
    TcpServerConfig scfg; scfg.bind_address = "127.0.0.1"; scfg.port = 0;
    TcpServer server(scfg);
    CommandExecConfig ecfg;
    ecfg.allowed_commands = {"/bin/echo"};
    CommandExecutor exec(ecfg);
    ProtocolCodec codec;
    CaptureLogger log;
    CommandDispatcher disp(server, exec, codec, ecfg, &log);
    auto state = std::make_shared<ConnectionCommandState>();

    auto r = disp.Dispatch(MakeReq("r1", nlohmann::json{{"command","/bin/true"},{"idempotency_key","k1"}}),
                           1, -1, state);
    assert(r.has_immediate);
    assert(r.immediate_response.code == ProtocolErrorCode::Forbidden);
    assert(r.immediate_response.error.has_value());
    assert((*r.immediate_response.error).value("reason", std::string{}) == "command_not_allowed");
    auto snap = InspectCommandIdempotencyForTest(*state, "k1");
    assert(!snap.has_key);
    assert(snap.entries_size == 0);

    bool saw_policy = false;
    for (const auto& l : log.snapshot()) {
        if (l.find("command_exec_policy_reject") != std::string::npos) saw_policy = true;
        assert(l.find("idempotency_key=k1") == std::string::npos);
        assert(l.find("/bin/true") == std::string::npos); // command not logged
    }
    assert(saw_policy);
}

void test_policy_allow_exact_match() {
    TcpServerConfig scfg; scfg.bind_address = "127.0.0.1"; scfg.port = 0;
    TcpServer server(scfg);
    CommandExecConfig ecfg;
    ecfg.allowed_commands = {"/bin/true"};
    CommandExecutor exec(ecfg);
    ProtocolCodec codec;
    CommandDispatcher disp(server, exec, codec, ecfg);
    auto state = std::make_shared<ConnectionCommandState>();
    auto r = disp.Dispatch(MakeReq("r1", nlohmann::json{{"command","/bin/true"}}), 1, -1, state);
    assert(r.async_started);
}

void test_dedup_conflict_same_key_different_request() {
    TcpServerConfig scfg; scfg.bind_address = "127.0.0.1"; scfg.port = 0;
    TcpServer server(scfg);
    CommandExecConfig ecfg;
    CommandExecutor exec(ecfg);
    ProtocolCodec codec;
    CommandDispatcher disp(server, exec, codec, ecfg);
    auto state = std::make_shared<ConnectionCommandState>();

    auto fp = actuator::command::ComputeCommandFingerprint("/bin/echo", {"a"}, ecfg.default_timeout_ms);
    auto rr = ResolveOrReserve(*state, "k1", fp, ecfg.max_idempotency_entries_per_conn);
    assert(rr.action == DedupAction::Reserved);
    actuator::command::CommandResult completed;
    completed.ok = true;
    completed.code = ProtocolErrorCode::Ok;
    completed.request_id = "old";
    completed.conn_id = 1;
    completed.idempotency_key = "k1";
    CompleteIfInflight(*state, "k1", fp, completed, ecfg.max_idempotency_entries_per_conn);

    auto r = disp.Dispatch(MakeReq("r2", nlohmann::json{{"command","/bin/echo"},{"args",{"b"}},{"idempotency_key","k1"}}),
                           1, -1, state);
    assert(r.has_immediate);
    assert(r.immediate_response.code == ProtocolErrorCode::Conflict);
    assert((*r.immediate_response.error).value("reason", std::string{}) == "idempotency_conflict");
}

void test_dedup_hit_returns_cached_result() {
    TcpServerConfig scfg; scfg.bind_address = "127.0.0.1"; scfg.port = 0;
    TcpServer server(scfg);
    CommandExecConfig ecfg;
    CommandExecutor exec(ecfg);
    ProtocolCodec codec;
    CommandDispatcher disp(server, exec, codec, ecfg);
    auto state = std::make_shared<ConnectionCommandState>();

    auto fp = actuator::command::ComputeCommandFingerprint("/bin/echo", {"a"}, ecfg.default_timeout_ms);
    auto rr = ResolveOrReserve(*state, "k1", fp, ecfg.max_idempotency_entries_per_conn);
    assert(rr.action == DedupAction::Reserved);
    actuator::command::CommandResult completed;
    completed.ok = true;
    completed.code = ProtocolErrorCode::Ok;
    completed.exit_code = 7;
    completed.stdout_text = "cached";
    completed.request_id = "old";
    completed.conn_id = 1;
    completed.idempotency_key = "k1";
    CompleteIfInflight(*state, "k1", fp, completed, ecfg.max_idempotency_entries_per_conn);

    auto r = disp.Dispatch(MakeReq("new-id", nlohmann::json{{"command","/bin/echo"},{"args",{"a"}},{"idempotency_key","k1"}}),
                           1, -1, state);
    assert(r.has_immediate);
    assert(r.immediate_response.ok == true);
    assert(r.immediate_response.code == ProtocolErrorCode::Ok);
    assert(r.immediate_response.id == "new-id");
    assert(r.immediate_response.data.value("stdout", std::string{}) == "cached");
    assert(r.immediate_response.data.value("exit_code", 0) == 7);
}

void test_dedup_inflight_same_fp_busy() {
    TcpServerConfig scfg; scfg.bind_address = "127.0.0.1"; scfg.port = 0;
    TcpServer server(scfg);
    CommandExecConfig ecfg;
    CommandExecutor exec(ecfg);
    ProtocolCodec codec;
    CommandDispatcher disp(server, exec, codec, ecfg);
    auto state = std::make_shared<ConnectionCommandState>();

    auto fp = actuator::command::ComputeCommandFingerprint("/bin/echo", {"a"}, ecfg.default_timeout_ms);
    auto rr = ResolveOrReserve(*state, "k1", fp, ecfg.max_idempotency_entries_per_conn);
    assert(rr.action == DedupAction::Reserved);

    auto r = disp.Dispatch(MakeReq("r2", nlohmann::json{{"command","/bin/echo"},{"args",{"a"}},{"idempotency_key","k1"}}),
                           1, -1, state);
    assert(r.has_immediate);
    assert(r.immediate_response.code == ProtocolErrorCode::Busy);
    assert((*r.immediate_response.error).value("reason", std::string{}) == "idempotency_inflight");
}

void test_dedup_cache_full_returns_busy() {
    TcpServerConfig scfg; scfg.bind_address = "127.0.0.1"; scfg.port = 0;
    TcpServer server(scfg);
    CommandExecConfig ecfg;
    ecfg.max_idempotency_entries_per_conn = 1;
    CommandExecutor exec(ecfg);
    ProtocolCodec codec;
    CommandDispatcher disp(server, exec, codec, ecfg);
    auto state = std::make_shared<ConnectionCommandState>();

    auto fp = actuator::command::ComputeCommandFingerprint("/bin/sleep", {"10"}, 1000);
    auto rr = ResolveOrReserve(*state, "busy", fp, ecfg.max_idempotency_entries_per_conn);
    assert(rr.action == DedupAction::Reserved);

    auto r = disp.Dispatch(MakeReq("r2", nlohmann::json{{"command","/bin/echo"},{"args",{"x"}},{"idempotency_key","new"},{"timeout_ms",1000}}),
                           1, -1, state);
    assert(r.has_immediate);
    assert(r.immediate_response.code == ProtocolErrorCode::Busy);
    assert((*r.immediate_response.error).value("reason", std::string{}) == "idempotency_cache_full");
}

void test_dedup_submit_fail_rolls_back_inflight() {
    TcpServerConfig scfg; scfg.bind_address = "127.0.0.1"; scfg.port = 0;
    TcpServer server(scfg);
    CommandExecConfig ecfg;
    ecfg.worker_threads = 1;
    ecfg.max_queue_size = 1;
    CommandExecutor exec(ecfg);
    ProtocolCodec codec;
    CommandDispatcher disp(server, exec, codec, ecfg);
    auto state = std::make_shared<ConnectionCommandState>();

    assert(exec.submit(actuator::command::CommandRequest{"/bin/sleep", {"2"}, 5000, std::nullopt, "b1", 1},
                       [](actuator::command::CommandResult) {}));
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    assert(exec.submit(actuator::command::CommandRequest{"/bin/sleep", {"2"}, 5000, std::nullopt, "b2", 1},
                       [](actuator::command::CommandResult) {}));

    auto r = disp.Dispatch(MakeReq("r1", nlohmann::json{{"command","/bin/true"},{"idempotency_key","k1"}}), 1, -1, state);
    assert(r.has_immediate);
    assert(r.immediate_response.code == ProtocolErrorCode::Busy);
    auto snap = InspectCommandIdempotencyForTest(*state, "k1");
    assert(!snap.has_key); // rolled back
    exec.stop();
}

void test_post_false_converges_to_completed() {
    TcpServerConfig scfg; scfg.bind_address = "127.0.0.1"; scfg.port = 0;
    TcpServer server(scfg);
    CommandExecConfig ecfg;
    CommandExecutor exec(ecfg);
    ProtocolCodec codec;
    CaptureLogger log;
    CommandDispatcher disp(server, exec, codec, ecfg, &log);
    auto state = std::make_shared<ConnectionCommandState>();

    server.set_fail_post_for_test(true);
    auto r = disp.Dispatch(MakeReq("r1", nlohmann::json{{"command","/bin/true"},{"idempotency_key","kpf"}}), 1, -1, state);
    assert(r.async_started);

    const bool converged = WaitUntil([&] {
        auto snap = InspectCommandIdempotencyForTest(*state, "kpf");
        return snap.key_is_completed && snap.inflight_count == 0;
    }, 3000);
    assert(converged);

    const bool saw_drop = WaitUntil([&] {
        for (const auto& l : log.snapshot()) {
            if (l.find("command_exec_drop") != std::string::npos &&
                l.find("reason=post_rejected") != std::string::npos) return true;
        }
        return false;
    }, 2000);
    assert(saw_drop);

    server.set_fail_post_for_test(false);
    exec.stop();
}

void test_post_false_same_key_same_fp_hits_cached() {
    TcpServerConfig scfg; scfg.bind_address = "127.0.0.1"; scfg.port = 0;
    TcpServer server(scfg);
    CommandExecConfig ecfg;
    CommandExecutor exec(ecfg);
    ProtocolCodec codec;
    CommandDispatcher disp(server, exec, codec, ecfg);
    auto state = std::make_shared<ConnectionCommandState>();

    server.set_fail_post_for_test(true);
    auto r1 = disp.Dispatch(MakeReq("r1", nlohmann::json{{"command","/bin/true"},{"idempotency_key","kpf"}}), 1, -1, state);
    assert(r1.async_started);
    assert(WaitUntil([&] { return InspectCommandIdempotencyForTest(*state, "kpf").key_is_completed; }, 3000));

    server.set_fail_post_for_test(false);
    auto r2 = disp.Dispatch(MakeReq("r2", nlohmann::json{{"command","/bin/true"},{"idempotency_key","kpf"}}), 1, -1, state);
    assert(r2.has_immediate);
    assert(r2.immediate_response.ok);
    assert(r2.immediate_response.code == ProtocolErrorCode::Ok);
    assert(r2.immediate_response.id == "r2"); // current request id
    assert(r2.immediate_response.data.value("exit_code", -1) == 0);
    exec.stop();
}

void test_post_false_same_key_different_fp_conflict() {
    TcpServerConfig scfg; scfg.bind_address = "127.0.0.1"; scfg.port = 0;
    TcpServer server(scfg);
    CommandExecConfig ecfg;
    CommandExecutor exec(ecfg);
    ProtocolCodec codec;
    CommandDispatcher disp(server, exec, codec, ecfg);
    auto state = std::make_shared<ConnectionCommandState>();

    server.set_fail_post_for_test(true);
    auto r1 = disp.Dispatch(MakeReq("r1", nlohmann::json{{"command","/bin/true"},{"idempotency_key","kpf"}}), 1, -1, state);
    assert(r1.async_started);
    assert(WaitUntil([&] { return InspectCommandIdempotencyForTest(*state, "kpf").key_is_completed; }, 3000));

    server.set_fail_post_for_test(false);
    auto r2 = disp.Dispatch(MakeReq("r2", nlohmann::json{{"command","/bin/echo"},{"args",{"different"}},{"idempotency_key","kpf"}}), 1, -1, state);
    assert(r2.has_immediate);
    assert(r2.immediate_response.code == ProtocolErrorCode::Conflict);
    assert((*r2.immediate_response.error).value("reason", std::string{}) == "idempotency_conflict");
    exec.stop();
}

}  // namespace

int main() {
    test_reject_missing_command();
    test_reject_unknown_payload_field();
    test_reject_timeout_range_and_type();
    test_reject_bad_args();
    test_reject_bad_idempotency_key();
    test_busy_when_queue_full();
    test_policy_reject_forbidden_no_side_effect();
    test_policy_allow_exact_match();
    test_dedup_conflict_same_key_different_request();
    test_dedup_hit_returns_cached_result();
    test_dedup_inflight_same_fp_busy();
    test_dedup_cache_full_returns_busy();
    test_dedup_submit_fail_rolls_back_inflight();
    test_post_false_converges_to_completed();
    test_post_false_same_key_same_fp_hits_cached();
    test_post_false_same_key_different_fp_conflict();
    return 0;
}
