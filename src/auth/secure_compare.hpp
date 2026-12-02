#pragma once

#include <cstddef>
#include <string_view>

namespace actuator::auth {

// Best-effort constant-time byte comparison for secrets/credentials.
// Avoids early return on content mismatch; performs fixed work over max(len)
// when lengths differ. Length equality may still be observable (low risk).
[[nodiscard]] inline bool SecureEqual(std::string_view lhs, std::string_view rhs) noexcept {
    const size_t lhs_size = lhs.size();
    const size_t rhs_size = rhs.size();
    volatile unsigned char diff = (lhs_size == rhs_size) ? 0u : 1u;
    const size_t n = (lhs_size > rhs_size) ? lhs_size : rhs_size;
    for (size_t i = 0; i < n; ++i) {
        const unsigned char lc = (i < lhs_size) ? static_cast<unsigned char>(lhs[i]) : 0u;
        const unsigned char rc = (i < rhs_size) ? static_cast<unsigned char>(rhs[i]) : 0u;
        diff |= static_cast<unsigned char>(lc ^ rc);
    }
    return diff == 0;
}

}  // namespace actuator::auth