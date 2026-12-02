#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

namespace actuator::upload {

[[nodiscard]] std::optional<std::vector<std::byte>> Base64Decode(std::string_view input);

}  // namespace actuator::upload