#pragma once

#include "net/logger.hpp"
#include "protocol/protocol.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace actuator::protocol {

class ProtocolCodec {
public:
    explicit ProtocolCodec(ProtocolLimits limits = {});

    // Extends known type set. Default includes "command.exec", "file.upload", "ping" (test/placeholder), "auth.login".
    // Not thread-safe with parse_request/is_known_type/set_audit_logger; use only during initialization or when read-only.
    void register_type(std::string type);
    void set_audit_logger(actuator::log::Logger* logger) noexcept;
    [[nodiscard]] bool is_known_type(std::string_view type) const;

    [[nodiscard]] const ProtocolLimits& limits() const noexcept;

    // Parses F-003 body as Request. Failure populates ProtocolError.request_id with best-effort safe id.
    // conn_id is used only for audit logging context; 0 means unknown.
    [[nodiscard]] ProtocolResult<Request> parse_request(std::span<const std::byte> body,
                                                        uint64_t conn_id = 0) const;

    // Serializes Response to JSON bytes suitable for FrameEncoder.
    [[nodiscard]] ProtocolResult<std::vector<std::byte>> serialize_response(const Response& resp) const;

    // Builds error response. id should prefer ProtocolError.request_id when available.
    [[nodiscard]] Response make_error(std::string_view id, ProtocolErrorCode code,
                                      std::string_view msg = {},
                                      std::string_view field = {}) const;

    [[nodiscard]] Response make_ok(std::string_view id, nlohmann::json data = nlohmann::json::object()) const;

    // Convenience: always returns encodable error response bytes; falls back to minimal INTERNAL_ERROR.
    [[nodiscard]] std::vector<std::byte> encode_error_response(std::string_view id,
                                                               ProtocolErrorCode code,
                                                               std::string_view msg = {},
                                                               std::string_view field = {}) const;

private:
    void audit_parse_error(uint64_t conn_id, const ProtocolError& err) const;

    ProtocolLimits limits_{};
    std::unordered_set<std::string> known_types_;
    actuator::log::Logger* audit_logger_ = nullptr;
};

}  // namespace actuator::protocol
