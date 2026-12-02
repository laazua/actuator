#pragma once

#include "auth/auth_config.hpp"

#include <optional>
#include <string_view>
#include <utility>

namespace actuator::auth {

template <typename T>
struct AuthResult {
    std::optional<T> value;
    AuthError error;

    [[nodiscard]] bool ok() const noexcept { return value.has_value(); }

    [[nodiscard]] static AuthResult Success(T v) {
        AuthResult r;
        r.value = std::move(v);
        return r;
    }

    [[nodiscard]] static AuthResult Fail(AuthError e) {
        AuthResult r;
        r.error = std::move(e);
        return r;
    }
};

class Authenticator {
public:
    [[nodiscard]] static AuthResult<Authenticator> Create(AuthConfig config);

    [[nodiscard]] bool Verify(std::string_view username, std::string_view credential) const noexcept;

    [[nodiscard]] const AuthConfig& config() const noexcept;

private:
    explicit Authenticator(AuthConfig config);
    AuthConfig config_;
};

}  // namespace actuator::auth