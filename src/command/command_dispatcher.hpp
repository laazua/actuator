#pragma once

#include "command/command_executor.hpp"
#include "net/logger.hpp"
#include "net/tcp_server.hpp"
#include "protocol/protocol_codec.hpp"

#include <cstdint>

namespace actuator::command {

struct CommandDispatchResult {
    bool async_started = false;
    actuator::protocol::Response immediate_response;
    bool has_immediate = false;
};

class CommandDispatcher {
public:
    CommandDispatcher(actuator::net::TcpServer& server,
                      CommandExecutor& executor,
                      const actuator::protocol::ProtocolCodec& codec,
                      CommandExecConfig cfg = {},
                      actuator::log::Logger* logger = nullptr);

    [[nodiscard]] CommandDispatchResult Dispatch(const actuator::protocol::Request& req,
                                                 uint64_t conn_id,
                                                 int conn_fd);

private:
    actuator::net::TcpServer& server_;
    CommandExecutor& executor_;
    const actuator::protocol::ProtocolCodec& codec_;
    CommandExecConfig cfg_;
    actuator::log::Logger* logger_ = nullptr;
};

}  // namespace actuator::command
