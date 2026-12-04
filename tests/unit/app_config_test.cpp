#include "app/app_config.hpp"

#include <unistd.h>

#include <cassert>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <string>
#include <vector>

namespace {

using actuator::app::ParseArgs;
using actuator::app::FormatConfigError;

std::function<const char*(const char*)> no_env() {
    return [](const char*) -> const char* { return nullptr; };
}

std::function<const char*(const char*)> map_env(const std::vector<std::pair<std::string, std::string>>& kv) {
    return [kv](const char* k) -> const char* {
        for (const auto& [ek, ev] : kv) {
            if (ek == k) return ev.c_str();
        }
        return nullptr;
    };
}

struct TmpDir {
    std::filesystem::path p;
    explicit TmpDir(const std::string& name) {
        p = std::filesystem::temp_directory_path() / ("actuator_" + name + "_" + std::to_string(::getpid()));
        std::filesystem::remove_all(p);
        std::filesystem::create_directories(p);
    }
    ~TmpDir() { std::error_code ec; std::filesystem::remove_all(p, ec); }
};

std::vector<char*> argv_from(const std::vector<std::string>& args) {
    std::vector<char*> out;
    out.reserve(args.size());
    for (const auto& s : args) out.push_back(const_cast<char*>(s.c_str()));
    return out;
}

void test_parse_minimal_required_args() {
    TmpDir td("cfg_min");
    std::vector<std::string> args = {"actuator", "--listen-host", "127.0.0.1", "--port", "9090",
                                     "--auth-user", "admin", "--auth-credential", "s3cret",
                                     "--upload-root", td.p.string()};
    auto av = argv_from(args);
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(r.ok);
    assert(!r.show_help);
    assert(r.config.listen_host == "127.0.0.1");
    assert(r.config.port == 9090);
    assert(r.config.port_set);
    assert(r.config.auth_user == "admin");
    assert(r.config.auth_credential == "s3cret");
    assert(r.config.upload_root == td.p);
}

void test_parse_env_fallback() {
    TmpDir td("cfg_env");
    std::vector<std::string> args = {"actuator"};
    auto av = argv_from(args);
    auto env = map_env({
        {"ACTUATOR_LISTEN_HOST", "0.0.0.0"},
        {"ACTUATOR_PORT", "8080"},
        {"ACTUATOR_AUTH_USER", "u"},
        {"ACTUATOR_AUTH_CREDENTIAL", "c"},
        {"ACTUATOR_UPLOAD_ROOT", td.p.string().c_str()},
    });
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), env);
    assert(r.ok);
    assert(r.config.listen_host == "0.0.0.0");
    assert(r.config.port == 8080);
    assert(r.config.auth_user == "u");
}

void test_cli_overrides_env() {
    TmpDir td("cfg_override");
    std::vector<std::string> args = {"actuator", "--port", "9091", "--auth-user", "cli-user"};
    auto av = argv_from(args);
    auto env = map_env({
        {"ACTUATOR_LISTEN_HOST", "127.0.0.1"},
        {"ACTUATOR_PORT", "8080"},
        {"ACTUATOR_AUTH_USER", "env-user"},
        {"ACTUATOR_AUTH_CREDENTIAL", "c"},
        {"ACTUATOR_UPLOAD_ROOT", td.p.string().c_str()},
    });
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), env);
    assert(r.ok);
    assert(r.config.port == 9091);
    assert(r.config.auth_user == "cli-user");
}

void test_missing_required_port() {
    TmpDir td("cfg_noport");
    std::vector<std::string> args = {"actuator", "--auth-user", "u", "--auth-credential", "c",
                                     "--upload-root", td.p.string()};
    auto av = argv_from(args);
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(!r.ok);
    assert(r.error.field == "port");
}

void test_missing_required_auth_credential() {
    TmpDir td("cfg_nocred");
    std::vector<std::string> args = {"actuator", "--port", "1", "--auth-user", "u",
                                     "--upload-root", td.p.string()};
    auto av = argv_from(args);
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(!r.ok);
    assert(r.error.field == "auth_credential");
    std::string msg = FormatConfigError(r.error);
    assert(msg.find("TOP_SECRET") == std::string::npos);
}

void test_invalid_port_non_numeric() {
    TmpDir td("cfg_badport");
    std::vector<std::string> args = {"actuator", "--port", "abc", "--auth-user", "u",
                                     "--auth-credential", "c", "--upload-root", td.p.string()};
    auto av = argv_from(args);
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(!r.ok);
    assert(r.error.field == "port");
}

void test_invalid_port_range() {
    TmpDir td("cfg_port_range");
    std::vector<std::string> args = {"actuator", "--port", "70000", "--auth-user", "u",
                                     "--auth-credential", "c", "--upload-root", td.p.string()};
    auto av = argv_from(args);
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(!r.ok);
    assert(r.error.field == "port");
}

void test_unknown_arg_rejected() {
    TmpDir td("cfg_unknown");
    std::vector<std::string> args = {"actuator", "--port", "1", "--auth-user", "u",
                                     "--auth-credential", "c", "--upload-root", td.p.string(),
                                     "--unknown=TOP_SECRET"};
    auto av = argv_from(args);
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(!r.ok);
    assert(r.error.field == "arg");
    std::string msg = FormatConfigError(r.error);
    assert(msg.find("TOP_SECRET") == std::string::npos);
    assert(msg.find("--unknown") != std::string::npos);
}

void test_credential_not_leaked_in_any_error() {
    TmpDir td("cfg_leak");
    // Trigger different errors while credential is present
    std::vector<std::string> args = {"actuator", "--port", "abc", "--auth-user", "u",
                                     "--auth-credential", "TOP_SECRET", "--upload-root", td.p.string()};
    auto av = argv_from(args);
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(!r.ok);
    std::string msg = FormatConfigError(r.error);
    assert(msg.find("TOP_SECRET") == std::string::npos);
    assert(r.error.field.find("TOP_SECRET") == std::string::npos);
    assert(r.error.message.find("TOP_SECRET") == std::string::npos);
}

void test_command_allow_csv_and_repeat() {
    TmpDir td("cfg_allow");
    std::vector<std::string> args = {"actuator", "--port", "1", "--auth-user", "u", "--auth-credential", "c",
                                     "--upload-root", td.p.string(),
                                     "--command-allow", "/bin/echo,/usr/bin/id",
                                     "--command-allow=/bin/true"};
    auto av = argv_from(args);
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(r.ok);
    assert(r.config.command_allow.size() == 3);
    assert(r.config.command_allow[0] == "/bin/echo");
    assert(r.config.command_allow[1] == "/usr/bin/id");
    assert(r.config.command_allow[2] == "/bin/true");
}

void test_command_timeout_invalid() {
    TmpDir td("cfg_timeout");
    std::vector<std::string> args = {"actuator", "--port", "1", "--auth-user", "u", "--auth-credential", "c",
                                     "--upload-root", td.p.string(), "--command-timeout-ms", "0"};
    auto av = argv_from(args);
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(!r.ok);
    assert(r.error.field == "command_timeout_ms");

    args[args.size() - 1] = "300001";
    av = argv_from(args);
    r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(!r.ok);
    assert(r.error.field == "command_timeout_ms");
}

void test_help_flag() {
    std::vector<std::string> args = {"actuator", "--help"};
    auto av = argv_from(args);
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(r.ok);
    assert(r.show_help);
}

void test_port_zero_allowed() {
    TmpDir td("cfg_port0");
    std::vector<std::string> args = {"actuator", "--port", "0", "--auth-user", "u", "--auth-credential", "c",
                                     "--upload-root", td.p.string()};
    auto av = argv_from(args);
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(r.ok);
    assert(r.config.port == 0);
    assert(r.config.port_set);
}

void test_max_connections_zero_rejected() {
    TmpDir td("cfg_maxc");
    std::vector<std::string> args = {"actuator", "--port", "1", "--auth-user", "u", "--auth-credential", "c",
                                     "--upload-root", td.p.string(), "--max-connections", "0"};
    auto av = argv_from(args);
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(!r.ok);
    assert(r.error.field == "max_connections");
}

void test_upload_root_missing_or_not_dir() {
    TmpDir td("cfg_up");
    std::filesystem::path missing = td.p / "nope";
    std::vector<std::string> args = {"actuator", "--port", "1", "--auth-user", "u", "--auth-credential", "c",
                                     "--upload-root", missing.string()};
    auto av = argv_from(args);
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(!r.ok);
    assert(r.error.field == "upload_root");

    std::filesystem::path file = td.p / "file";
    { std::ofstream(file.string()) << "x"; }
    args.back() = file.string();
    av = argv_from(args);
    r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(!r.ok);
    assert(r.error.field == "upload_root");
}

void test_cli_overrides_env_matrix() {
    TmpDir td("cfg_matrix");
    std::vector<std::string> args = {"actuator",
        "--listen-host", "127.0.0.2", "--port", "9092", "--auth-user", "cli-u",
        "--auth-credential", "cli-c", "--upload-root", td.p.string(),
        "--command-timeout-ms", "5000", "--max-connections", "10"};
    auto av = argv_from(args);
    auto env = map_env({
        {"ACTUATOR_LISTEN_HOST", "10.0.0.1"},
        {"ACTUATOR_PORT", "1"},
        {"ACTUATOR_AUTH_USER", "env-u"},
        {"ACTUATOR_AUTH_CREDENTIAL", "env-c"},
        {"ACTUATOR_UPLOAD_ROOT", "/nope"},
        {"ACTUATOR_COMMAND_TIMEOUT_MS", "1000"},
        {"ACTUATOR_MAX_CONNECTIONS", "1"},
    });
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), env);
    assert(r.ok);
    assert(r.config.listen_host == "127.0.0.2");
    assert(r.config.port == 9092);
    assert(r.config.auth_user == "cli-u");
    assert(r.config.auth_credential == "cli-c");
    assert(r.config.command_timeout_ms == 5000);
    assert(r.config.max_connections == 10);
}

void test_tls_client_auth_defaults_off() {
    TmpDir td("cfg_tls_default");
    std::vector<std::string> args = {"actuator", "--port", "1", "--auth-user", "u", "--auth-credential", "c",
                                     "--upload-root", td.p.string()};
    auto av = argv_from(args);
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(r.ok);
    assert(r.config.tls_client_auth == "off");
    assert(r.config.tls_ca_file.empty());
}

void test_tls_client_auth_matrix() {
    TmpDir td("cfg_tls_mtx");
    const std::string root = td.p.string();
    auto base = [&](std::vector<std::string> extra) {
        std::vector<std::string> args = {"actuator", "--port", "1", "--auth-user", "u",
                                         "--auth-credential", "c", "--upload-root", root};
        args.insert(args.end(), extra.begin(), extra.end());
        auto av = argv_from(args);
        return ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    };

    // off + tls-ca rejected (ambiguous)
    auto r1 = base({"--tls-cert", "server.crt", "--tls-key", "server.key", "--tls-ca", "ca.crt"});
    assert(!r1.ok);
    assert(r1.error.field == "tls_ca");

    // required without tls
    auto r2 = base({"--tls-client-auth", "required"});
    assert(!r2.ok);
    assert(r2.error.field == "tls_client_auth");

    // required without ca
    auto r3 = base({"--tls-cert", "server.crt", "--tls-key", "server.key", "--tls-client-auth", "required"});
    assert(!r3.ok);
    assert(r3.error.field == "tls_ca");

    // required with ca ok
    auto r4 = base({"--tls-cert", "server.crt", "--tls-key", "server.key",
                    "--tls-ca", "ca.crt", "--tls-client-auth", "required"});
    assert(r4.ok);
    assert(r4.config.tls_client_auth == "required");
    assert(r4.config.tls_ca_file == "ca.crt");

    // invalid mode
    auto r5 = base({"--tls-cert", "server.crt", "--tls-key", "server.key", "--tls-client-auth", "optional"});
    assert(!r5.ok);
    assert(r5.error.field == "tls_client_auth");

    // ca without tls
    auto r6 = base({"--tls-ca", "ca.crt"});
    assert(!r6.ok);
    assert(r6.error.field == "tls_ca");
}

void test_tls_client_auth_env_and_no_leak() {
    TmpDir td("cfg_tls_env");
    std::vector<std::string> args = {"actuator", "--port", "bad"};
    auto av = argv_from(args);
    auto env = map_env({
        {"ACTUATOR_LISTEN_HOST", "127.0.0.1"},
        {"ACTUATOR_AUTH_USER", "u"},
        {"ACTUATOR_AUTH_CREDENTIAL", "TOP_SECRET"},
        {"ACTUATOR_UPLOAD_ROOT", td.p.string().c_str()},
        {"ACTUATOR_TLS_CERT", "/secret/server.crt"},
        {"ACTUATOR_TLS_KEY", "/secret/server.key"},
        {"ACTUATOR_TLS_CA_CERT", "/secret/ca.crt"},
        {"ACTUATOR_TLS_CLIENT_AUTH", "required"},
    });
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), env);
    assert(!r.ok);  // bad port
    const std::string msg = FormatConfigError(r.error);
    assert(msg.find("TOP_SECRET") == std::string::npos);
    assert(msg.find("/secret/") == std::string::npos);
}

void test_mtls_required_allows_missing_auth_user_and_credential() {
    TmpDir td("cfg_noauth_mtls");
    std::vector<std::string> args = {"actuator",
                                     "--port",
                                     "9090",
                                     "--upload-root",
                                     td.p.string(),
                                     "--tls-cert",
                                     "server.crt",
                                     "--tls-key",
                                     "server.key",
                                     "--tls-ca",
                                     "ca.crt",
                                     "--tls-client-auth",
                                     "required"};
    auto av = argv_from(args);
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(r.ok);
    assert(r.config.auth_user.empty());
    assert(r.config.auth_credential.empty());
    assert(r.config.password_auth_enabled == false);
}

void test_mtls_required_allows_both_auth_user_and_credential() {
    TmpDir td("cfg_auth_mtls");
    std::vector<std::string> args = {"actuator",
                                     "--port",
                                     "9090",
                                     "--auth-user",
                                     "admin",
                                     "--auth-credential",
                                     "s3cret",
                                     "--upload-root",
                                     td.p.string(),
                                     "--tls-cert",
                                     "server.crt",
                                     "--tls-key",
                                     "server.key",
                                     "--tls-ca",
                                     "ca.crt",
                                     "--tls-client-auth",
                                     "required"};
    auto av = argv_from(args);
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(r.ok);
    assert(r.config.password_auth_enabled == true);
}

void test_mtls_required_rejects_only_auth_user() {
    TmpDir td("cfg_half_user");
    std::vector<std::string> args = {"actuator",
                                     "--port",
                                     "9090",
                                     "--auth-user",
                                     "admin",
                                     "--upload-root",
                                     td.p.string(),
                                     "--tls-cert",
                                     "server.crt",
                                     "--tls-key",
                                     "server.key",
                                     "--tls-ca",
                                     "ca.crt",
                                     "--tls-client-auth",
                                     "required"};
    auto av = argv_from(args);
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(!r.ok);
    assert(r.error.field == "auth_credential");
    assert(r.error.message ==
           "auth-user and auth-credential must be both set or both empty when tls-client-auth=required");
    std::string msg = FormatConfigError(r.error);
    assert(msg.find("admin") == std::string::npos);
}

void test_mtls_required_rejects_only_auth_credential() {
    TmpDir td("cfg_half_cred");
    std::vector<std::string> args = {"actuator",
                                     "--port",
                                     "9090",
                                     "--auth-credential",
                                     "TOP_SECRET",
                                     "--upload-root",
                                     td.p.string(),
                                     "--tls-cert",
                                     "server.crt",
                                     "--tls-key",
                                     "server.key",
                                     "--tls-ca",
                                     "ca.crt",
                                     "--tls-client-auth",
                                     "required"};
    auto av = argv_from(args);
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(!r.ok);
    assert(r.error.field == "auth_user");
    assert(r.error.message ==
           "auth-user and auth-credential must be both set or both empty when tls-client-auth=required");
    std::string msg = FormatConfigError(r.error);
    assert(msg.find("TOP_SECRET") == std::string::npos);
}

void test_tls_off_missing_auth_user_fails() {
    TmpDir td("cfg_off_no_user");
    std::vector<std::string> args = {"actuator", "--port", "1", "--auth-credential", "c",
                                     "--upload-root", td.p.string()};
    auto av = argv_from(args);
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(!r.ok);
    assert(r.error.field == "auth_user");
}

void test_tls_server_auth_only_missing_auth_fails() {
    TmpDir td("cfg_tls_noauth");
    std::vector<std::string> args = {"actuator",
                                     "--port",
                                     "1",
                                     "--upload-root",
                                     td.p.string(),
                                     "--tls-cert",
                                     "server.crt",
                                     "--tls-key",
                                     "server.key"};
    auto av = argv_from(args);
    auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
    assert(!r.ok);
    assert(r.error.field == "auth_user" || r.error.field == "auth_credential");
}

void test_password_auth_enabled_derived_value() {
    TmpDir td("cfg_derived");
    // default/non-mTLS + complete creds -> true
    {
        std::vector<std::string> args = {"actuator", "--port", "1", "--auth-user", "u", "--auth-credential", "c",
                                         "--upload-root", td.p.string()};
        auto av = argv_from(args);
        auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
        assert(r.ok);
        assert(r.config.password_auth_enabled == true);
    }
    // mTLS required + both empty -> false
    {
        std::vector<std::string> args = {"actuator", "--port", "1", "--upload-root", td.p.string(),
                                         "--tls-cert", "server.crt", "--tls-key", "server.key",
                                         "--tls-ca", "ca.crt", "--tls-client-auth", "required"};
        auto av = argv_from(args);
        auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
        assert(r.ok);
        assert(r.config.password_auth_enabled == false);
    }
    // mTLS required + both present -> true
    {
        std::vector<std::string> args = {"actuator",
                                         "--port",
                                         "1",
                                         "--auth-user",
                                         "u",
                                         "--auth-credential",
                                         "c",
                                         "--upload-root",
                                         td.p.string(),
                                         "--tls-cert",
                                         "server.crt",
                                         "--tls-key",
                                         "server.key",
                                         "--tls-ca",
                                         "ca.crt",
                                         "--tls-client-auth",
                                         "required"};
        auto av = argv_from(args);
        auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
        assert(r.ok);
        assert(r.config.password_auth_enabled == true);
    }
    // help path should not produce unsafe bypass; show_help returns ok with defaults
    {
        std::vector<std::string> args = {"actuator", "--help"};
        auto av = argv_from(args);
        auto r = ParseArgs(static_cast<int>(av.size()), av.data(), no_env());
        assert(r.ok);
        assert(r.show_help);
        assert(r.config.password_auth_enabled == true);
    }
}

}  // namespace

int main() {
    test_parse_minimal_required_args();
    test_parse_env_fallback();
    test_cli_overrides_env();
    test_missing_required_port();
    test_missing_required_auth_credential();
    test_invalid_port_non_numeric();
    test_invalid_port_range();
    test_unknown_arg_rejected();
    test_credential_not_leaked_in_any_error();
    test_command_allow_csv_and_repeat();
    test_command_timeout_invalid();
    test_help_flag();
    test_port_zero_allowed();
    test_max_connections_zero_rejected();
    test_upload_root_missing_or_not_dir();
    test_cli_overrides_env_matrix();
    test_tls_client_auth_defaults_off();
    test_tls_client_auth_matrix();
    test_tls_client_auth_env_and_no_leak();
    test_mtls_required_allows_missing_auth_user_and_credential();
    test_mtls_required_allows_both_auth_user_and_credential();
    test_mtls_required_rejects_only_auth_user();
    test_mtls_required_rejects_only_auth_credential();
    test_tls_off_missing_auth_user_fails();
    test_tls_server_auth_only_missing_auth_fails();
    test_password_auth_enabled_derived_value();
    std::fprintf(stderr, "app_config_unit_test: OK\n");
    return 0;
}
