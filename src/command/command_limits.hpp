#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace actuator::command {

struct CommandExecConfig {
    size_t worker_threads = 2;
    size_t max_queue_size = 32;
    uint32_t default_timeout_ms = 30000;
    uint32_t max_timeout_ms = 300000;
    size_t max_stdout_bytes = 64 * 1024;
    size_t max_stderr_bytes = 64 * 1024;
    size_t max_total_output_bytes = 128 * 1024;
    size_t max_command_bytes = 256;
    size_t max_args = 64;
    size_t max_arg_bytes = 4096;
    size_t max_idempotency_key_bytes = 128;
    uint32_t term_grace_ms = 200;
    uint32_t kill_reap_ms = 2000;
    uint32_t drain_poll_slack_ms = 100;
    // F-008
    size_t max_idempotency_entries_per_conn = 32;  // [1,128], out of range => config validation reject
    std::vector<std::string> allowed_commands;     // empty = allow all validated commands (compat)
};

}  // namespace actuator::command
