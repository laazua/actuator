#include "command/command_runner.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cassert>
#include <chrono>
#include <csignal>
#include <string>
#include <thread>
#include <vector>

namespace {

using actuator::command::CommandExecConfig;
using actuator::command::CommandRequest;
using actuator::command::CommandRunner;

CommandRequest MakeReq(std::string cmd, std::vector<std::string> args = {}, uint32_t timeout_ms = 5000) {
    CommandRequest r;
    r.command = std::move(cmd);
    r.args = std::move(args);
    r.timeout_ms = timeout_ms;
    r.request_id = "r1";
    r.conn_id = 1;
    return r;
}

void test_run_simple_command_success() {
    CommandExecConfig cfg;
    auto res = CommandRunner::Run(MakeReq("/bin/echo", {"-n", "ok"}), cfg, nullptr);
    assert(res.ok);
    assert(res.code == actuator::protocol::ProtocolErrorCode::Ok);
    assert(res.exit_code == 0);
    assert(res.stdout_text == "ok");
    assert(res.timed_out == false);
}

void test_run_command_nonzero_exit() {
    CommandExecConfig cfg;
    auto res = CommandRunner::Run(MakeReq("/bin/false"), cfg, nullptr);
    assert(res.ok);
    assert(res.code == actuator::protocol::ProtocolErrorCode::Ok);
    assert(res.exit_code != 0);
    assert(res.timed_out == false);
}

void test_run_command_stderr() {
    CommandExecConfig cfg;
    // /bin/sh -c is not allowed by service payload, but runner is internal; use it to generate stderr.
    auto res = CommandRunner::Run(MakeReq("/bin/sh", {"-c", "echo err 1>&2"}), cfg, nullptr);
    assert(res.ok);
    assert(res.exit_code == 0);
    assert(res.stderr_text.find("err") != std::string::npos);
}

void test_run_command_timeout_kills_process_group() {
    CommandExecConfig cfg;
    cfg.term_grace_ms = 100;
    cfg.kill_reap_ms = 1000;
    auto res = CommandRunner::Run(MakeReq("/bin/sleep", {"10"}, 100), cfg, nullptr);
    assert(!res.ok);
    assert(res.code == actuator::protocol::ProtocolErrorCode::Timeout);
    assert(res.timed_out == true);
    assert(res.exit_code == -1);
}

void test_run_command_stdout_truncated() {
    CommandExecConfig cfg;
    cfg.max_stdout_bytes = 16;
    cfg.max_total_output_bytes = 16;
    auto res = CommandRunner::Run(MakeReq("/bin/sh", {"-c", "yes x | head -n 1000"}), cfg, nullptr);
    assert(res.ok);
    assert(res.truncated == true);
    assert(res.stdout_text.size() <= 16);
}

void test_run_command_not_found_exec_failed_fixed_response() {
    CommandExecConfig cfg;
    auto res = CommandRunner::Run(MakeReq("/definitely/not/a/real/command_xyz"), cfg, nullptr);
    assert(res.ok);
    assert(res.code == actuator::protocol::ProtocolErrorCode::Ok);
    assert(res.exit_code == 127);
    assert(res.stdout_text == "");
    assert(res.stderr_text == "exec failed");
    assert(res.timed_out == false);
    assert(res.truncated == false);
}

void test_run_command_invalid_utf8_replaced() {
    CommandExecConfig cfg;
    auto res = CommandRunner::Run(MakeReq("/bin/sh", {"-c", "printf 'a\\xffb'"}), cfg, nullptr);
    assert(res.ok);
    assert(res.code == actuator::protocol::ProtocolErrorCode::Ok);
    assert(res.stdout_text.find("\xEF\xBF\xBD") != std::string::npos);
}

void test_run_command_args_passed_as_argv() {
    CommandExecConfig cfg;
    auto res = CommandRunner::Run(MakeReq("/bin/printf", {"%s", "a b;echo BAD"}), cfg, nullptr);
    assert(res.ok);
    assert(res.exit_code == 0);
    assert(res.stdout_text == "a b;echo BAD");
}

void test_run_command_child_no_leaked_fds() {
    int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    assert(::listen(fd, 1) == 0);

    CommandExecConfig cfg;
    auto res = CommandRunner::Run(MakeReq("/bin/ls", {"/proc/self/fd"}), cfg, nullptr);
    assert(res.ok);
    assert(res.exit_code == 0);
    const std::string needle = std::to_string(fd);
    assert(res.stdout_text.find("\n" + needle + "\n") == std::string::npos);
    ::close(fd);
}

void test_run_command_timeout_reap_bounded() {
    CommandExecConfig cfg;
    cfg.term_grace_ms = 100;
    cfg.kill_reap_ms = 500;
    cfg.drain_poll_slack_ms = 50;
    const auto start = std::chrono::steady_clock::now();
    auto res = CommandRunner::Run(MakeReq("/bin/sh", {"-c", "trap '' TERM; sleep 10"}, 100), cfg, nullptr);
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - start)
                             .count();
    assert(res.timed_out == true);
    assert(res.code == actuator::protocol::ProtocolErrorCode::Timeout ||
           res.code == actuator::protocol::ProtocolErrorCode::ExecFailed);
    assert(elapsed < 5000);
}

}  // namespace

int main() {
    test_run_simple_command_success();
    test_run_command_nonzero_exit();
    test_run_command_stderr();
    test_run_command_timeout_kills_process_group();
    test_run_command_stdout_truncated();
    test_run_command_not_found_exec_failed_fixed_response();
    test_run_command_invalid_utf8_replaced();
    test_run_command_args_passed_as_argv();
    test_run_command_child_no_leaked_fds();
    test_run_command_timeout_reap_bounded();
    return 0;
}
