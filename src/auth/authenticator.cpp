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
        return AuthResult<Authenticator>::Success(Authenticator(std::move(config)));
    } catch (...) {
        return AuthResult<Authenticator>::Fail(AuthError{"config", "invalid auth config"});
    }
}

Authenticator::Authenticator(AuthConfig config) : config_(std::move(config)) {}

bool Authenticator::Verify(std::string_view username, std::string_view credential) const noexcept {
    try {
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

const AuthConfig& Authenticator::config() const noexcept {
    return config_;
}

}  // namespace actuator::auth