#pragma once

#include "auth/auth_gate.hpp"
#include "auth/auth_state.hpp"
#include "command/command_dispatcher.hpp"
#include "net/tcp_server.hpp"
#include "protocol/frame_codec.hpp"
#include "protocol/protocol_codec.hpp"
#include "upload/upload_dispatcher.hpp"

#include <cstdint>
#include <memory>
#include <string>

namespace actuator::dispatch {

struct ConnectionHandlerConfig {
    std::string auth_user;
    std::string auth_credential;
    size_t max_username_bytes = 256;
    size_t max_credential_bytes = 256;
    actuator::log::Logger* logger = nullptr;
};

struct ConnectionHandlerDeps {
    actuator::command::CommandDispatcher* command_dispatcher = nullptr;
    actuator::upload::UploadDispatcher* upload_dispatcher = nullptr;
};

class ConnectionHandler {
public:
    ConnectionHandler(ConnectionHandlerConfig cfg, std::shared_ptr<ConnectionHandlerDeps> deps);

    [[nodiscard]] actuator::net::Callbacks MakeCallbacks();

private:
    ConnectionHandlerConfig cfg_;
    std::shared_ptr<ConnectionHandlerDeps> deps_;
    std::shared_ptr<actuator::auth::AuthGate> gate_;
};

}  // namespace actuator::dispatch