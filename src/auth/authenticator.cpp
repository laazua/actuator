#include "auth/authenticator.hpp"

#include "auth/secure_compare.hpp"

#include <exception>
#include <utility>

namespace actuator::auth {

AuthResult<Authenticator> Authenticator::Create(AuthConfig config) {
    try {
        auto err = ValidateAuthConfig(config);
        if (err.has_value()) {
            return AuthResult<Authenticator>::Fail(*err);
        }
        return AuthResult<Authenticator>::Success(Authenticator(std::move(config), true));
    } catch (...) {
        return AuthResult<Authenticator>::Fail(AuthError{"config", "invalid auth config"});
    }
}

Authenticator Authenticator::CreateDisabled() noexcept {
    return Authenticator(AuthConfig{}, false);
}

Authenticator::Authenticator(AuthConfig config, bool enabled)
    : config_(std::move(config)), enabled_(enabled) {}

bool Authenticator::Verify(std::string_view username, std::string_view credential) const noexcept {
    try {
        if (!enabled_) {
            return false;
        }
        if (username.empty() || credential.empty()) {
            return false;
        }
        const bool user_ok = SecureEqual(username, config_.username);
        const bool cred_ok = SecureEqual(credential, config_.credential);
        return user_ok && cred_ok;
    } catch (...) {
        return false;
    }
}

bool Authenticator::password_auth_enabled() const noexcept {
    return enabled_;
}

const AuthConfig& Authenticator::config() const noexcept {
    return config_;
}

}  // namespace actuator::auth