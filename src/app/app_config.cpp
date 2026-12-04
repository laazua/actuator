#include "app/app_config.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdlib>
#include <sstream>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <utility>

namespace actuator::app {
namespace {

constexpr uint32_t kMaxCommandTimeoutMs = 300000;

std::string trim_copy(std::string_view s) {
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return std::string(s.substr(b, e - b));
}

std::string arg_name_only(std::string_view arg) {
    if (!arg.starts_with("--")) return std::string(arg);
    const size_t eq = arg.find('=');
    std::string_view name = (eq == std::string_view::npos) ? arg.substr(2) : arg.substr(2, eq - 2);
    return "--" + std::string(name);
}

const char* lookup_env(const std::function<const char*(const char*)>& getenv_fn, const char* name) {
    if (getenv_fn) return getenv_fn(name);
    return std::getenv(name);
}

bool parse_u64(std::string_view s, uint64_t& out) {
    if (s.empty()) return false;
    uint64_t v = 0;
    const auto* b = s.data();
    const auto* e = s.data() + s.size();
    auto [ptr, ec] = std::from_chars(b, e, v);
    if (ec != std::errc{} || ptr != e) return false;
    out = v;
    return true;
}

ParseResult fail(std::string field, std::string message) {
    ParseResult r;
    r.ok = false;
    r.error = ConfigError{std::move(field), std::move(message)};
    return r;
}

}  // namespace

std::string FormatConfigError(const ConfigError& err) {
    return "actuator: invalid config: " + err.field + ": " + err.message;
}

std::string UsageText(const char* prog) {
    std::ostringstream os;
    os << "Usage: " << (prog ? prog : "actuator") << " [options]\n"
       << "  --listen-host <host>         Listen host (env ACTUATOR_LISTEN_HOST, default 127.0.0.1)\n"
       << "  --port <port>                Listen port, required (env ACTUATOR_PORT)\n"
       << "  --auth-user <user>           Auth user (env ACTUATOR_AUTH_USER). Required unless --tls-client-auth=required with complete TLS cert/key/ca\n"
       << "  --auth-credential <secret>   Auth credential (env ACTUATOR_AUTH_CREDENTIAL; env preferred). Required unless --tls-client-auth=required with complete TLS cert/key/ca\n"
       << "  --upload-root <dir>          Upload root dir, required (env ACTUATOR_UPLOAD_ROOT)\n"
       << "  --command-allow <csv>        Allowed commands, optional repeat/comma-separated (env ACTUATOR_COMMAND_ALLOW)\n"
       << "  --command-timeout-ms <ms>    Command timeout ms, optional (env ACTUATOR_COMMAND_TIMEOUT_MS)\n"
       << "  --max-connections <n>        Max connections, optional (env ACTUATOR_MAX_CONNECTIONS)\n"
       << "  --tls-cert <path>            TLS server certificate PEM (env ACTUATOR_TLS_CERT; must pair with --tls-key)\n"
       << "  --tls-key <path>             TLS server private key PEM (env ACTUATOR_TLS_KEY; must pair with --tls-cert)\n"
       << "  --tls-ca <path>              Client CA PEM for mTLS (env ACTUATOR_TLS_CA_CERT; required when --tls-client-auth=required)\n"
       << "  --tls-client-auth <mode>     Client cert auth: off|required (env ACTUATOR_TLS_CLIENT_AUTH, default off)\n"
       << "  --help                       Show this help\n"
       << "When --tls-cert and --tls-key are configured, the listening port is TLS-only.\n"
       << "When --tls-client-auth=required, clients must present a certificate signed by --tls-ca.\n"
       << "See also: actuator certs --help\n";
    return os.str();
}

ParseResult ParseArgs(int argc, char* const argv[], const std::function<const char*(const char*)>& getenv_fn) {
    ParseResult r;
    r.ok = false;

    std::unordered_map<std::string, std::string> kv;  // last wins for scalar
    std::vector<std::string> cmd_allow_raw;
    bool has_cmd_allow_cli = false;

    for (int i = 1; i < argc; ++i) {
        std::string_view arg(argv[i] ? argv[i] : "");
        if (arg == "--help" || arg == "-h") {
            r.ok = true;
            r.show_help = true;
            r.config.show_help = true;
            return r;
        }
        if (!arg.starts_with("--")) {
            // unknown non-flag argument: report name/type only, never echo value
            return fail("arg", "unknown argument");
        }

        std::string key;
        std::string value;
        bool has_value = false;
        const size_t eq = arg.find('=');
        if (eq != std::string_view::npos) {
            key = std::string(arg.substr(2, eq - 2));
            value = std::string(arg.substr(eq + 1));
            has_value = true;
        } else {
            key = std::string(arg.substr(2));
            if (i + 1 < argc) {
                std::string_view next(argv[i + 1] ? argv[i + 1] : "");
                // Next token is a value only when it doesn't look like another flag.
                if (!next.starts_with("--")) {
                    value = std::string(next);
                    has_value = true;
                    ++i;
                }
            }
        }

        if (!has_value) {
            // flags with no value: reject
            if (key == "command-allow") { has_cmd_allow_cli = true; cmd_allow_raw.emplace_back(""); continue; }
            return fail(key, "missing value for --" + key);
        }

        if (key == "listen-host" || key == "port" || key == "auth-user" || key == "auth-credential" ||
            key == "upload-root" || key == "command-timeout-ms" || key == "max-connections" ||
            key == "tls-cert" || key == "tls-key" || key == "tls-ca" || key == "tls-client-auth") {
            kv[key] = value;
        } else if (key == "command-allow") {
            has_cmd_allow_cli = true;
            cmd_allow_raw.push_back(value);
        } else {
            // unknown arg: report name only, never value
            return fail("arg", "unknown argument: " + arg_name_only(arg));
        }
    }

    auto get_scalar = [&](const char* cli_key, const char* env_key) -> std::optional<std::string> {
        auto it = kv.find(cli_key);
        if (it != kv.end()) return it->second;
        const char* ev = lookup_env(getenv_fn, env_key);
        if (ev != nullptr) return std::string(ev);
        return std::nullopt;
    };

    AppConfig cfg;
    if (auto v = get_scalar("listen-host", "ACTUATOR_LISTEN_HOST")) cfg.listen_host = *v;
    if (auto v = get_scalar("auth-user", "ACTUATOR_AUTH_USER")) cfg.auth_user = *v;
    if (auto v = get_scalar("auth-credential", "ACTUATOR_AUTH_CREDENTIAL")) cfg.auth_credential = *v;
    if (auto v = get_scalar("upload-root", "ACTUATOR_UPLOAD_ROOT")) cfg.upload_root = *v;

    if (auto v = get_scalar("port", "ACTUATOR_PORT")) {
        uint64_t p = 0;
        if (!parse_u64(*v, p) || p > 65535) {
            return fail("port", "port must be an integer in [0,65535]");
        }
        cfg.port = static_cast<uint16_t>(p);
        cfg.port_set = true;
    }

    if (auto v = get_scalar("command-timeout-ms", "ACTUATOR_COMMAND_TIMEOUT_MS")) {
        uint64_t ms = 0;
        if (!parse_u64(*v, ms) || ms == 0 || ms > kMaxCommandTimeoutMs) {
            return fail("command_timeout_ms", "command-timeout-ms must be in [1,300000]");
        }
        cfg.command_timeout_ms = static_cast<uint32_t>(ms);
    }

    if (auto v = get_scalar("max-connections", "ACTUATOR_MAX_CONNECTIONS")) {
        uint64_t n = 0;
        if (!parse_u64(*v, n) || n == 0) {
            return fail("max_connections", "max-connections must be > 0");
        }
        cfg.max_connections = static_cast<size_t>(n);
    }

    if (auto v = get_scalar("tls-cert", "ACTUATOR_TLS_CERT")) {
        cfg.tls_cert_file = *v;
    }
    if (auto v = get_scalar("tls-key", "ACTUATOR_TLS_KEY")) {
        cfg.tls_key_file = *v;
    }
    if (auto v = get_scalar("tls-ca", "ACTUATOR_TLS_CA_CERT")) {
        cfg.tls_ca_file = *v;
    }
    if (auto v = get_scalar("tls-client-auth", "ACTUATOR_TLS_CLIENT_AUTH")) {
        cfg.tls_client_auth = *v;
    }

    const bool has_tls_cert = !cfg.tls_cert_file.empty();
    const bool has_tls_key = !cfg.tls_key_file.empty();
    if (has_tls_cert != has_tls_key) {
        if (!has_tls_cert) {
            return fail("tls_cert", "tls-cert and tls-key must be both set or both empty");
        }
        return fail("tls_key", "tls-cert and tls-key must be both set or both empty");
    }
    const bool has_tls = has_tls_cert && has_tls_key;
    const bool has_tls_ca = !cfg.tls_ca_file.empty();

    if (cfg.tls_client_auth != "off" && cfg.tls_client_auth != "required") {
        return fail("tls_client_auth", "tls-client-auth must be one of: off|required");
    }
    const bool tls_client_auth_required = (cfg.tls_client_auth == "required");

    if (!has_tls) {
        if (tls_client_auth_required) {
            return fail("tls_client_auth", "tls-client-auth=required requires tls-cert and tls-key");
        }
        if (has_tls_ca) {
            return fail("tls_ca", "tls-ca requires tls-cert and tls-key");
        }
    } else {
        if (tls_client_auth_required && !has_tls_ca) {
            return fail("tls_ca", "tls-client-auth=required requires tls-ca");
        }
        if (!tls_client_auth_required && has_tls_ca) {
            return fail("tls_ca", "tls-ca requires tls-client-auth=required");
        }
    }

    // command-allow: CLI wins over env if any CLI --command-allow present
    std::vector<std::string> allow_raw;
    if (has_cmd_allow_cli) {
        allow_raw = cmd_allow_raw;
    } else {
        const char* ev = lookup_env(getenv_fn, "ACTUATOR_COMMAND_ALLOW");
        if (ev != nullptr) {
            allow_raw.emplace_back(ev);
        }
    }
    for (const auto& raw : allow_raw) {
        size_t start = 0;
        bool any = false;
        while (start <= raw.size()) {
            const size_t comma = raw.find(',', start);
            const std::string_view part =
                (comma == std::string_view::npos) ? raw.substr(start) : raw.substr(start, comma - start);
            std::string item = trim_copy(part);
            if (item.empty()) {
                return fail("command_allow", "command-allow contains empty element");
            }
            cfg.command_allow.push_back(std::move(item));
            any = true;
            if (comma == std::string_view::npos) break;
            start = comma + 1;
        }
        if (!any) {
            return fail("command_allow", "command-allow contains empty element");
        }
    }

    // Required fields
    if (cfg.listen_host.empty()) return fail("listen_host", "listen-host is required");
    if (!cfg.port_set) return fail("port", "port is required");

    const bool mtls_required_complete =
        tls_client_auth_required && has_tls && has_tls_ca;
    if (mtls_required_complete) {
        const bool has_auth_user = !cfg.auth_user.empty();
        const bool has_auth_credential = !cfg.auth_credential.empty();
        if (has_auth_user != has_auth_credential) {
            constexpr const char* kMsg =
                "auth-user and auth-credential must be both set or both empty when tls-client-auth=required";
            if (has_auth_user) {
                return fail("auth_credential", kMsg);
            }
            return fail("auth_user", kMsg);
        }
        cfg.password_auth_enabled = has_auth_user && has_auth_credential;
    } else {
        if (cfg.auth_user.empty()) return fail("auth_user", "auth-user is required");
        if (cfg.auth_credential.empty()) return fail("auth_credential", "auth-credential is required");
        cfg.password_auth_enabled = true;
    }

    if (cfg.upload_root.empty()) return fail("upload_root", "upload-root is required");

    // upload_root existence/dir check (fail-fast, non-sensitive)
    {
        std::error_code ec;
        if (!std::filesystem::exists(cfg.upload_root, ec) || ec) {
            return fail("upload_root", "upload-root must exist and be a directory");
        }
        if (!std::filesystem::is_directory(cfg.upload_root, ec) || ec) {
            return fail("upload_root", "upload-root must exist and be a directory");
        }
    }

    r.ok = true;
    r.config = std::move(cfg);
    return r;
}

}  // namespace actuator::app
