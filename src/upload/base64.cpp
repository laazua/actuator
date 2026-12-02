#include "upload/base64.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

namespace actuator::upload {
namespace {

constexpr std::array<int8_t, 256> BuildTable() {
    std::array<int8_t, 256> t{};
    for (auto& v : t) v = -1;
    for (int i = 0; i < 26; ++i) t[static_cast<size_t>('A' + i)] = static_cast<int8_t>(i);
    for (int i = 0; i < 26; ++i) t[static_cast<size_t>('a' + i)] = static_cast<int8_t>(26 + i);
    for (int i = 0; i < 10; ++i) t[static_cast<size_t>('0' + i)] = static_cast<int8_t>(52 + i);
    t[static_cast<size_t>('+')] = 62;
    t[static_cast<size_t>('/')] = 63;
    return t;
}

}  // namespace

std::optional<std::vector<std::byte>> Base64Decode(std::string_view input) {
    static constexpr auto kTable = BuildTable();
    if (input.empty()) {
        return std::vector<std::byte>{};
    }
    if (input.size() % 4 != 0) {
        return std::nullopt;
    }

    size_t pad = 0;
    if (!input.empty() && input.back() == '=') pad++;
    if (input.size() > 1 && input[input.size() - 2] == '=') pad++;
    if (pad > 2) return std::nullopt;

    std::vector<std::byte> out;
    out.reserve((input.size() / 4) * 3);

    for (size_t i = 0; i < input.size(); i += 4) {
        int vals[4] = {-1, -1, -1, -1};
        for (int j = 0; j < 4; ++j) {
            const unsigned char c = static_cast<unsigned char>(input[i + static_cast<size_t>(j)]);
            if (c == '=') {
                if (i + static_cast<size_t>(j) < input.size() - pad) return std::nullopt;
                vals[j] = -2;  // pad
            } else {
                const int8_t v = kTable[c];
                if (v < 0) return std::nullopt;
                vals[j] = v;
            }
        }
        if (vals[0] < 0 || vals[1] < 0) return std::nullopt;
        if (vals[2] == -2 && vals[3] != -2) return std::nullopt;

        const uint32_t triple = (static_cast<uint32_t>(vals[0]) << 18) |
                                (static_cast<uint32_t>(vals[1]) << 12) |
                                (static_cast<uint32_t>(vals[2] >= 0 ? vals[2] : 0) << 6) |
                                static_cast<uint32_t>(vals[3] >= 0 ? vals[3] : 0);

        out.push_back(static_cast<std::byte>((triple >> 16) & 0xFF));
        if (vals[2] != -2) out.push_back(static_cast<std::byte>((triple >> 8) & 0xFF));
        if (vals[3] != -2) out.push_back(static_cast<std::byte>(triple & 0xFF));
    }
    return out;
}

}  // namespace actuator::upload