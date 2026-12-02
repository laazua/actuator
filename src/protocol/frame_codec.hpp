#pragma once

#include "net/logger.hpp"
#include "protocol/frame.hpp"
#include "protocol/status.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace actuator::protocol {

class FrameEncoder {
public:
    explicit FrameEncoder(FrameCodecConfig config = {});

    [[nodiscard]] Status status() const noexcept;
    [[nodiscard]] const FrameCodecConfig& config() const noexcept;

    // Appends encoded frame [4B big-endian length][body] to out.
    [[nodiscard]] Status encode(std::span<const std::byte> body, std::vector<std::byte>& out) const;

    // Convenience: returns encoded frame.
    [[nodiscard]] std::pair<Status, std::vector<std::byte>> encode(std::span<const std::byte> body) const;

private:
    FrameCodecConfig config_{};
    Status status_ = Status::Ok();
};

class FrameDecoder {
public:
    explicit FrameDecoder(FrameCodecConfig config = {});

    void set_audit_logger(actuator::log::Logger* logger, uint64_t conn_id = 0) noexcept;

    [[nodiscard]] Status status() const noexcept;
    [[nodiscard]] bool failed() const noexcept;
    [[nodiscard]] const FrameCodecConfig& config() const noexcept;
    [[nodiscard]] size_t buffered_bytes() const noexcept;

    // Appends incoming bytes and emits complete bodies (without header) into out_frames.
    // Ok means input consumed/parsed with no protocol error; 0..N frames may be emitted.
    // Error means bad stream/limit/overflow; decoder becomes failed until reset().
    [[nodiscard]] Status push(std::span<const std::byte> data,
                              std::vector<std::vector<std::byte>>& out_frames);

    void reset();

private:
    [[nodiscard]] Status fail(Status error);
    void compact_if_needed();
    void audit_error(const Status& error) const;

    FrameCodecConfig config_{};
    Status status_ = Status::Ok();
    bool failed_ = false;
    std::vector<std::byte> buffer_;
    size_t offset_ = 0;
    actuator::log::Logger* audit_logger_ = nullptr;
    uint64_t audit_conn_id_ = 0;
};

}  // namespace actuator::protocol
