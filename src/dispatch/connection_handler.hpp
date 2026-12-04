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
#include <optional>
#include <string>

namespace actuator::dispatch {

struct ConnectionHandlerConfig {
    std::string auth_user;
    std::string auth_credential;
    bool password_auth_enabled = true;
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
    struct CreateError {
        std::string field;    // non-sensitive
        std::string message;  // non-sensitive, no credential values
    };

    [[nodiscard]] static std::optional<ConnectionHandler> Create(
        ConnectionHandlerConfig cfg, std::shared_ptr<ConnectionHandlerDeps> deps,
        CreateError* out_error = nullptr);

    // Requires a valid (non-moved-from) handler; Create() guarantees gate_ is non-null.
    [[nodiscard]] actuator::net::Callbacks MakeCallbacks();

private:
    ConnectionHandler(ConnectionHandlerConfig cfg, std::shared_ptr<ConnectionHandlerDeps> deps,
                      std::shared_ptr<actuator::auth::AuthGate> gate);

    ConnectionHandlerConfig cfg_;
    std::shared_ptr<ConnectionHandlerDeps> deps_;
    std::shared_ptr<actuator::auth::AuthGate> gate_;
};

}  // namespace actuator::dispatch