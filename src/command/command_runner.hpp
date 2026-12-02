#pragma once

#include "command/command_limits.hpp"
#include "net/logger.hpp"
#include "protocol/protocol_error.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace actuator::command {

struct CommandRequest {
    std::string command;
    std::vector<std::string> args;
    uint32_t timeout_ms = 30000;
    std::optional<std::string> idempotency_key;
    std::string request_id;
    uint64_t conn_id = 0;
};

struct CommandResult {
    actuator::protocol::ProtocolErrorCode code = actuator::protocol::ProtocolErrorCode::Ok;
    bool ok = true;
    int exit_code = 0;
    std::string stdout_text;
    std::string stderr_text;
    bool timed_out = false;
    bool truncated = false;
    uint64_t duration_ms = 0;
    std::optional<std::string> idempotency_key;
    std::string request_id;
    uint64_t conn_id = 0;
};

class CommandRunner {
public:
    [[nodiscard]] static CommandResult Run(const CommandRequest& req,
                                           const CommandExecConfig& cfg,
                                           actuator::log::Logger* logger = nullptr);
};

}  // namespace actuator::command
