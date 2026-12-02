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
using actuator::command::ConnectionCommandState;
using actuator::net::TcpServer;
using actuator::net::TcpServerConfig;
using actuator::protocol::ProtocolCodec;
using actuator::protocol::ProtocolErrorCode;
using actuator::protocol::Request;

class CaptureLogger : public actuator::log::Logger {
public:
    void log(actuator::log::LogLevel level, std::string_view message) override {
        (void)level;
        lines.emplace_back(message);
    }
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
    assert(state->entries.empty()); // no dedup side effect

    bool saw_policy = false;
    for (const auto& l : log.lines) {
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
    // async or immediate busy not expected here; should be submitted
    assert(r.async_started || (r.has_immediate && r.immediate_response.code == ProtocolErrorCode::Busy) == false);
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
    auto e = std::make_shared<actuator::command::CommandIdempotencyEntry>();
    e->key = "k1"; e->fingerprint = fp; e->state = actuator::command::CommandIdempotencyState::Completed;
    e->completed_result = actuator::command::CommandResult{};
    e->completed_result.ok = true; e->completed_result.code = ProtocolErrorCode::Ok;
    e->completed_result.request_id = "old"; e->completed_result.idempotency_key = "k1";
    state->entries["k1"] = e; state->completed_count = 1; state->completed_lru.push_front("k1");
    state->completed_lru_index["k1"] = state->completed_lru.begin();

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
    auto e = std::make_shared<actuator::command::CommandIdempotencyEntry>();
    e->key = "k1"; e->fingerprint = fp; e->state = actuator::command::CommandIdempotencyState::Completed;
    e->completed_result.ok = true;
    e->completed_result.code = ProtocolErrorCode::Ok;
    e->completed_result.exit_code = 7;
    e->completed_result.stdout_text = "cached";
    e->completed_result.request_id = "old";
    e->completed_result.conn_id = 1;
    e->completed_result.idempotency_key = "k1";
    state->entries["k1"] = e; state->completed_count = 1; state->completed_lru.push_front("k1");
    state->completed_lru_index["k1"] = state->completed_lru.begin();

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
    auto e = std::make_shared<actuator::command::CommandIdempotencyEntry>();
    e->key = "k1"; e->fingerprint = fp; e->state = actuator::command::CommandIdempotencyState::InFlight;
    state->entries["k1"] = e; state->inflight_count = 1;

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
    auto e = std::make_shared<actuator::command::CommandIdempotencyEntry>();
    e->key = "busy"; e->fingerprint = fp; e->state = actuator::command::CommandIdempotencyState::InFlight;
    state->entries["busy"] = e; state->inflight_count = 1;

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
    assert(state->entries.find("k1") == state->entries.end()); // rolled back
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
    return 0;
}