#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace actuator::app {

struct AppConfig {
    std::string listen_host = "127.0.0.1";
    bool port_set = false;
    uint16_t port = 0;
    std::string auth_user;
    std::string auth_credential;
    bool password_auth_enabled = true;  // derived: false only for mtls required + both auth fields empty
    std::filesystem::path upload_root;
    std::vector<std::string> command_allow;
    uint32_t command_timeout_ms = 30000;
    size_t max_connections = 1024;
    std::string tls_cert_file;
    std::string tls_key_file;
    std::string tls_ca_file;
    std::string tls_client_auth = "off";
    bool show_help = false;
};

struct ConfigError {
    std::string field;    // non-sensitive
    std::string message;  // non-sensitive, must not contain credential value
};

struct ParseResult {
    bool ok = false;
    AppConfig config;
    ConfigError error;
    bool show_help = false;
};

// Parses CLI args and environment variables. CLI overrides env.
// getenv_fn: returns env value or nullptr. If null, uses ::getenv.
// Errors never include credential values.
[[nodiscard]] ParseResult ParseArgs(
    int argc, char* const argv[],
    const std::function<const char*(const char*)>& getenv_fn = {});

// Formats a non-sensitive stderr line.
[[nodiscard]] std::string FormatConfigError(const ConfigError& err);

// Usage text (non-sensitive).
[[nodiscard]] std::string UsageText(const char* prog);

}  // namespace actuator::app
