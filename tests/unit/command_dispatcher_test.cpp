#include "command/command_dispatcher.hpp"

#include "net/tcp_server.hpp"
#include "protocol/protocol_codec.hpp"

#include <atomic>
#include <cassert>
#include <chrono>
#include <functional>
#include <thread>

namespace {

using actuator::command::CommandDispatchResult;
using actuator::command::CommandDispatcher;
using actuator::command::CommandExecConfig;
using actuator::command::CommandExecutor;
using actuator::net::TcpServer;
using actuator::net::TcpServerConfig;
using actuator::protocol::ProtocolCodec;
using actuator::protocol::ProtocolErrorCode;
using actuator::protocol::Request;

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
    std::this_thread::sleep_for(std::chrono::milliseconds(50)); // let worker pick up b1
    const bool s2 = exec.submit(actuator::command::CommandRequest{"/bin/sleep", {"2"}, 5000, std::nullopt, "b2", 1},
                                [](actuator::command::CommandResult) {});
    assert(s2);

    auto r = disp.Dispatch(MakeReq("r1", nlohmann::json{{"command","/bin/true"}}), 1, -1);
    assert(r.has_immediate);
    assert(r.immediate_response.code == ProtocolErrorCode::Busy);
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
    return 0;
}
