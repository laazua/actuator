#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace actuator::auth {

inline constexpr size_t kMaxAuthFieldBytesLimit = 1024;

struct AuthConfig {
    std::string username;    // injected; must not be empty
    std::string credential;  // injected; must not be empty; never log
    size_t max_username_bytes = 256;
    size_t max_credential_bytes = 256;
};

struct AuthError {
    std::string field;    // non-sensitive field/rule name
    std::string message;  // non-sensitive fixed message, no credential values
};

[[nodiscard]] inline bool HasControlChars(std::string_view s) noexcept {
    for (unsigned char c : s) {
        if (c <= 0x1Fu || c == 0x7Fu) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] inline std::optional<AuthError> ValidateAuthConfig(const AuthConfig& config) {
    if (config.max_username_bytes == 0 || config.max_username_bytes > kMaxAuthFieldBytesLimit) {
        return AuthError{"max_username_bytes", "invalid auth config limit"};
    }
    if (config.max_credential_bytes == 0 || config.max_credential_bytes > kMaxAuthFieldBytesLimit) {
        return AuthError{"max_credential_bytes", "invalid auth config limit"};
    }
    if (config.username.empty()) {
        return AuthError{"username", "invalid auth config: username"};
    }
    if (config.username.size() > config.max_username_bytes) {
        return AuthError{"username", "invalid auth config: username"};
    }
    if (HasControlChars(config.username)) {
        return AuthError{"username", "invalid auth config: username"};
    }
    if (config.credential.empty()) {
        return AuthError{"credential", "invalid auth config: credential"};
    }
    if (config.credential.size() > config.max_credential_bytes) {
        return AuthError{"credential", "invalid auth config: credential"};
    }
    if (HasControlChars(config.credential)) {
        return AuthError{"credential", "invalid auth config: credential"};
    }
    return std::nullopt;
}

}  // namespace actuator::auth