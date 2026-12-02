#pragma once

#include "net/logger.hpp"
#include "net/tcp_server.hpp"
#include "protocol/protocol_codec.hpp"
#include "upload/upload_config.hpp"
#include "upload/upload_executor.hpp"
#include "upload/upload_session.hpp"

#include <cstdint>
#include <memory>
#include <string>

namespace actuator::upload {

struct UploadDispatchResult {
    bool async_started = false;
    bool has_immediate = false;
    actuator::protocol::Response immediate_response;
};

class UploadDispatcher {
public:
    UploadDispatcher(actuator::net::TcpServer& server,
                     UploadExecutor& executor,
                     const actuator::protocol::ProtocolCodec& codec,
                     UploadConfig cfg,
                     std::string upload_root_real,
                     actuator::log::Logger* logger = nullptr);

    [[nodiscard]] UploadDispatchResult Dispatch(const actuator::protocol::Request& req,
                                                uint64_t conn_id,
                                                int conn_fd,
                                                std::shared_ptr<ConnectionUploadState> state);

    // Poll-thread only. Cleans receiving sessions; for in_flight submits AbortCleanup (B6).
    void AbortConnectionUploads(ConnectionUploadState& state, uint64_t conn_id);

private:
    actuator::net::TcpServer& server_;
    UploadExecutor& executor_;
    const actuator::protocol::ProtocolCodec& codec_;
    UploadConfig cfg_;
    std::string upload_root_real_;
    actuator::log::Logger* logger_ = nullptr;
};

}  // namespace actuator::upload