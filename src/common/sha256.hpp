#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace actuator::common {

using Sha256Digest = std::array<uint8_t, 32>;

[[nodiscard]] Sha256Digest Sha256(std::string_view data);
[[nodiscard]] Sha256Digest Sha256(const std::vector<std::byte>& data);
[[nodiscard]] std::string Sha256Hex(std::string_view data);
[[nodiscard]] std::string Sha256Hex(const std::vector<std::byte>& data);
[[nodiscard]] std::string ToHex(const Sha256Digest& digest);

}  // namespace actuator::common
