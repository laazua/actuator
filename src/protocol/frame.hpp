#pragma once

#include "protocol/status.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

namespace actuator::protocol {

inline constexpr uint32_t kFrameHeaderSize = 4;
inline constexpr uint32_t kDefaultMaxBodySize = 1024u * 1024u;       // 1MiB
inline constexpr uint32_t kHardMaxBodySize = 16u * 1024u * 1024u;   // 16MiB

struct FrameCodecConfig {
    uint32_t max_body_size = kDefaultMaxBodySize;
};

[[nodiscard]] inline Status ValidateFrameCodecConfig(const FrameCodecConfig& config) {
    if (config.max_body_size == 0) {
        return Status::InvalidArgument("max_body_size must be > 0");
    }
    if (config.max_body_size > kHardMaxBodySize) {
        return Status::InvalidArgument("max_body_size exceeds hard limit");
    }
    return Status::Ok();
}

inline void EncodeU32Be(uint32_t value, std::byte out[kFrameHeaderSize]) noexcept {
    out[0] = static_cast<std::byte>((value >> 24) & 0xFFu);
    out[1] = static_cast<std::byte>((value >> 16) & 0xFFu);
    out[2] = static_cast<std::byte>((value >> 8) & 0xFFu);
    out[3] = static_cast<std::byte>(value & 0xFFu);
}

[[nodiscard]] inline uint32_t DecodeU32Be(std::span<const std::byte, kFrameHeaderSize> in) noexcept {
    return (static_cast<uint32_t>(std::to_integer<unsigned char>(in[0])) << 24) |
           (static_cast<uint32_t>(std::to_integer<unsigned char>(in[1])) << 16) |
           (static_cast<uint32_t>(std::to_integer<unsigned char>(in[2])) << 8) |
           (static_cast<uint32_t>(std::to_integer<unsigned char>(in[3])));
}

}  // namespace actuator::protocol
