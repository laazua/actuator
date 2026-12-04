#include "auth/auth_gate.hpp"
#include "auth/authenticator.hpp"
#include "auth/secure_compare.hpp"
#include "net/logger.hpp"
#include "protocol/protocol_codec.hpp"

#include <cassert>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using actuator::auth::AuthConfig;
using actuator::auth::AuthError;
using actuator::auth::Authenticator;
using actuator::auth::AuthGate;
using actuator::auth::ConnectionAuthState;
using actuator::auth::GateResult;
using actuator::auth::kMaxAuthFailures;
using actuator::auth::SecureEqual;
using actuator::auth::ValidateAuthConfig;
using actuator::log::LogLevel;
using actuator::log::Logger;
using actuator::protocol::ProtocolCodec;
using actuator::protocol::ProtocolErrorCode;
using actuator::protocol::Request;

class TestLogger : public Logger {
public:
    void log(LogLevel level, std::string_view message) override {
        entries.push_back({level, std::string(message)});
    }

    struct Entry {
        LogLevel level;
        std::string message;
    };
    std::vector<Entry> entries;
};

[[nodiscard]] Request MakeRequest(std::string id, std::string type, nlohmann::json payload = nlohmann::json::object()) {
    Request req;
    req.v = 1;
    req.id = std::move(id);
    req.type = std::move(type);
    req.payload = std::move(payload);
    return req;
}

[[nodiscard]] bool Contains(const std::string& haystack, std::string_view needle) {
    return haystack.find(needle) != std::string::npos;
}

void test_secure_equal_same_returns_true() {
    assert(SecureEqual("secret", "secret"));
    assert(SecureEqual("", ""));
}

void test_secure_equal_diff_content_returns_false() {
    assert(!SecureEqual("secret", "secreT"));
    assert(!SecureEqual("abc", "axc"));
}

void test_secure_equal_diff_length_returns_false() {
    assert(!SecureEqual("short", "longer-value"));
    assert(!SecureEqual("a", ""));
}

void test_secure_equal_empty() {
    assert(SecureEqual("", ""));
    assert(!SecureEqual("", "x"));
    assert(!SecureEqual("x", ""));
}

void test_secure_equal_same_prefix() {
    assert(!SecureEqual("secret", "secret1"));
    assert(!SecureEqual("secret1", "secret"));
}

void test_auth_config_validate_rejects_empty() {
    {
        AuthConfig cfg;
        auto err = ValidateAuthConfig(cfg);
        assert(err.has_value());
    }
    {
        AuthConfig cfg;
        cfg.username = "";
        cfg.credential = "cred";
        assert(ValidateAuthConfig(cfg).has_value());
    }
    {
        AuthConfig cfg;
        cfg.username = "user";
        cfg.credential = "";
        assert(ValidateAuthConfig(cfg).has_value());
    }
}

void test_auth_config_validate_rejects_oversized() {
    {
        AuthConfig cfg;
        cfg.username = std::string(257, 'u');
        cfg.credential = "cred";
        auto err = ValidateAuthConfig(cfg);
        assert(err.has_value());
        assert(err->field == "username");
    }
    {
        AuthConfig cfg;
        cfg.username = "user";
        cfg.credential = std::string(257, 'c');
        auto err = ValidateAuthConfig(cfg);
        assert(err.has_value());
        assert(err->field == "credential");
    }
}

void test_auth_config_validate_rejects_control_chars() {
    {
        AuthConfig cfg;
        cfg.username = std::string("us\001er", 5);
        cfg.credential = "cred";
        auto err = ValidateAuthConfig(cfg);
        assert(err.has_value());
        assert(err->field == "username");
        assert(err->message.find('\001') == std::string::npos);
        assert(err->message.find(std::string("us\001er", 5)) == std::string::npos);
    }
    {
        AuthConfig cfg;
        cfg.username = "user";
        cfg.credential = std::string("cr\177ed", 5);
        auto err = ValidateAuthConfig(cfg);
        assert(err.has_value());
        assert(err->field == "credential");
        assert(err->message.find('\177') == std::string::npos);
    }
}

void test_auth_config_validate_rejects_invalid_limits() {
    {
        AuthConfig cfg;
        cfg.username = "user";
        cfg.credential = "cred";
        cfg.max_username_bytes = 0;
        assert(ValidateAuthConfig(cfg).has_value());
    }
    {
        AuthConfig cfg;
        cfg.username = "user";
        cfg.credential = "cred";
        cfg.max_credential_bytes = 0;
        assert(ValidateAuthConfig(cfg).has_value());
    }
    {
        AuthConfig cfg;
        cfg.username = "user";
        cfg.credential = "cred";
        cfg.max_username_bytes = actuator::auth::kMaxAuthFieldBytesLimit + 1;
        assert(ValidateAuthConfig(cfg).has_value());
    }
}

void test_authenticator_create_fails_fast() {
    const std::string secret = "TOP_SECRET_VALUE";
    // empty
    {
        AuthConfig cfg;
        auto r = Authenticator::Create(cfg);
        assert(!r.ok());
        assert(!r.value.has_value());
    }
    // oversized credential
    {
        AuthConfig cfg;
        cfg.username = "user";
        cfg.credential = std::string(300, 'x');
        auto r = Authenticator::Create(cfg);
        assert(!r.ok());
        assert(r.error.message.find(cfg.credential) == std::string::npos);
    }
    // control char in credential - failure path must not leak credential
    {
        AuthConfig cfg;
        cfg.username = "user";
        cfg.credential = std::string("sec") + std::string(1, '\001') + secret;
        auto r = Authenticator::Create(cfg);
        assert(!r.ok());
        assert(!r.value.has_value());
        assert(r.error.message.find(secret) == std::string::npos);
        assert(r.error.field.find(secret) == std::string::npos);
        assert(r.error.message.find('\001') == std::string::npos);
    }
    // invalid limits
    {
        AuthConfig cfg;
        cfg.username = "user";
        cfg.credential = "cred";
        cfg.max_username_bytes = 0;
        auto r = Authenticator::Create(cfg);
        assert(!r.ok());
    }
}

void test_authenticator_create_success() {
    AuthConfig cfg;
    cfg.username = "user";
    cfg.credential = "cred";
    auto r = Authenticator::Create(cfg);
    assert(r.ok());
    assert(r.value.has_value());
    assert(r.value->config().username == "user");
}

void test_authenticator_verify_success() {
    AuthConfig cfg;
    cfg.username = "user";
    cfg.credential = "cred";
    auto r = Authenticator::Create(std::move(cfg));
    assert(r.ok());
    assert(r.value->Verify("user", "cred"));
}

void test_authenticator_verify_wrong_credential() {
    AuthConfig cfg;
    cfg.username = "user";
    cfg.credential = "cred";
    auto auth = Authenticator::Create(std::move(cfg));
    assert(auth.ok());
    assert(!auth.value->Verify("user", "wrong"));
}

void test_authenticator_verify_wrong_username() {
    AuthConfig cfg;
    cfg.username = "user";
    cfg.credential = "cred";
    auto auth = Authenticator::Create(std::move(cfg));
    assert(auth.ok());
    assert(!auth.value->Verify("other", "cred"));
}

void test_authenticator_verify_no_early_return_observable_contract() {
    AuthConfig cfg;
    cfg.username = "user";
    cfg.credential = "credential";
    auto auth = Authenticator::Create(std::move(cfg));
    assert(auth.ok());
    // Same behavior regardless of mismatch position/content; implementation uses SecureEqual.
    assert(!auth.value->Verify("user", "Credential"));
    assert(!auth.value->Verify("user", "credential1"));
    assert(!auth.value->Verify("user", "xredential"));
    assert(auth.value->Verify("user", "credential"));
}

[[nodiscard]] AuthGate MakeGate(TestLogger* logger = nullptr) {
    AuthConfig cfg;
    cfg.username = "admin";
    cfg.credential = "s3cret";
    auto auth = Authenticator::Create(std::move(cfg));
    assert(auth.ok());
    return AuthGate(std::move(*auth.value), logger);
}

[[nodiscard]] AuthGate MakeDisabledGate(TestLogger* logger = nullptr) {
    return AuthGate(Authenticator::CreateDisabled(), logger);
}

[[nodiscard]] Request WrongLogin(std::string id) {
    return MakeRequest(std::move(id), "auth.login",
                       nlohmann::json{{"username", "admin"}, {"credential", "bad"}});
}

[[nodiscard]] Request OkLogin(std::string id) {
    return MakeRequest(std::move(id), "auth.login",
                       nlohmann::json{{"username", "admin"}, {"credential", "s3cret"}});
}

void test_gate_rejects_unauthenticated_non_login() {
    AuthGate gate = MakeGate();
    ConnectionAuthState state;
    auto req = MakeRequest("r1", "command.exec", nlohmann::json::object());
    auto res = gate.Process(state, req, 1);
    assert(res.handled);
    assert(res.response.ok == false);
    assert(res.response.code == ProtocolErrorCode::Unauthorized);
    assert(state.authenticated == false);
}

void test_gate_allows_auth_login_when_unauthenticated() {
    AuthGate gate = MakeGate();
    ConnectionAuthState state;
    auto req = MakeRequest("r1", "auth.login", nlohmann::json{{"username", "admin"}, {"credential", "s3cret"}});
    auto res = gate.Process(state, req, 1);
    assert(res.handled);
    assert(res.response.code == ProtocolErrorCode::Ok);
    assert(state.authenticated == true);
}

void test_gate_login_success_sets_state() {
    TestLogger logger;
    AuthGate gate = MakeGate(&logger);
    ConnectionAuthState state;
    auto req = MakeRequest("login-1", "auth.login", nlohmann::json{{"username", "admin"}, {"credential", "s3cret"}});
    auto res = gate.Process(state, req, 42);
    assert(res.handled);
    assert(res.response.ok == true);
    assert(res.response.code == ProtocolErrorCode::Ok);
    assert(res.response.data["authenticated"] == true);
    assert(state.authenticated == true);
}

void test_gate_login_failure_keeps_unauthenticated() {
    AuthGate gate = MakeGate();
    ConnectionAuthState state;
    auto req = MakeRequest("r1", "auth.login", nlohmann::json{{"username", "admin"}, {"credential", "wrong"}});
    auto res = gate.Process(state, req, 1);
    assert(res.handled);
    assert(res.response.code == ProtocolErrorCode::Unauthorized);
    assert(state.authenticated == false);
}

void test_gate_login_invalid_payload() {
    AuthGate gate = MakeGate();
    ConnectionAuthState state;
    // missing username
    {
        auto req = MakeRequest("r1", "auth.login", nlohmann::json{{"credential", "s3cret"}});
        auto res = gate.Process(state, req, 1);
        assert(res.handled);
        assert(res.response.code == ProtocolErrorCode::InvalidRequest);
    }
    // missing credential
    {
        auto req = MakeRequest("r2", "auth.login", nlohmann::json{{"username", "admin"}});
        auto res = gate.Process(state, req, 1);
        assert(res.handled);
        assert(res.response.code == ProtocolErrorCode::InvalidRequest);
    }
    // wrong type
    {
        auto req = MakeRequest("r3", "auth.login", nlohmann::json{{"username", 1}, {"credential", "s3cret"}});
        auto res = gate.Process(state, req, 1);
        assert(res.handled);
        assert(res.response.code == ProtocolErrorCode::InvalidRequest);
    }
    // empty
    {
        auto req = MakeRequest("r4", "auth.login", nlohmann::json{{"username", ""}, {"credential", "s3cret"}});
        auto res = gate.Process(state, req, 1);
        assert(res.handled);
        assert(res.response.code == ProtocolErrorCode::InvalidRequest);
    }
    // oversized
    {
        auto req = MakeRequest("r5", "auth.login",
                               nlohmann::json{{"username", std::string(300, 'u')}, {"credential", "s3cret"}});
        auto res = gate.Process(state, req, 1);
        assert(res.handled);
        assert(res.response.code == ProtocolErrorCode::InvalidRequest);
    }
}

void test_gate_login_rejects_control_chars_in_payload() {
    TestLogger logger;
    AuthGate gate = MakeGate(&logger);
    ConnectionAuthState state;
    const std::string raw_user = std::string("adm\001in");
    const std::string raw_cred = std::string("s3\177cret");

    {
        auto req = MakeRequest("r1", "auth.login", nlohmann::json{{"username", raw_user}, {"credential", "s3cret"}});
        auto res = gate.Process(state, req, 7);
        assert(res.handled);
        assert(res.response.code == ProtocolErrorCode::InvalidRequest);
        auto bytes = ProtocolCodec{}.serialize_response(res.response);
        assert(bytes.ok());
        std::string body(bytes.value->size(), '\0');
        for (size_t i = 0; i < bytes.value->size(); ++i) {
            body[i] = static_cast<char>(std::to_integer<unsigned char>((*bytes.value)[i]));
        }
        assert(body.find(raw_user) == std::string::npos);
        assert(body.find('\001') == std::string::npos);
    }
    {
        auto req = MakeRequest("r2", "auth.login", nlohmann::json{{"username", "admin"}, {"credential", raw_cred}});
        auto res = gate.Process(state, req, 7);
        assert(res.handled);
        assert(res.response.code == ProtocolErrorCode::InvalidRequest);
    }
    for (const auto& e : logger.entries) {
        assert(e.message.find(raw_user) == std::string::npos);
        assert(e.message.find(raw_cred) == std::string::npos);
        assert(e.message.find('\001') == std::string::npos);
        assert(e.message.find('\177') == std::string::npos);
    }
}

void test_gate_rejects_unknown_payload_field_safe() {
    AuthGate gate = MakeGate();
    ConnectionAuthState state;
    auto req = MakeRequest("r1", "auth.login",
                           nlohmann::json{{"username", "admin"}, {"credential", "s3cret"}, {"extra", "ignored"}});
    auto res = gate.Process(state, req, 1);
    assert(res.handled);
    assert(res.response.code == ProtocolErrorCode::Ok);
    assert(state.authenticated == true);
}

void test_gate_repeat_login_idempotent_success() {
    AuthGate gate = MakeGate();
    ConnectionAuthState state;
    auto req = MakeRequest("r1", "auth.login", nlohmann::json{{"username", "admin"}, {"credential", "s3cret"}});
    auto r1 = gate.Process(state, req, 1);
    assert(r1.handled && r1.response.code == ProtocolErrorCode::Ok);
    assert(state.authenticated);
    auto r2 = gate.Process(state, req, 1);
    assert(r2.handled && r2.response.code == ProtocolErrorCode::Ok);
    assert(state.authenticated);
}

void test_gate_repeat_login_invalid_does_not_downgrade() {
    AuthGate gate = MakeGate();
    ConnectionAuthState state;
    auto ok_req = MakeRequest("r1", "auth.login", nlohmann::json{{"username", "admin"}, {"credential", "s3cret"}});
    auto bad_req = MakeRequest("r2", "auth.login", nlohmann::json{{"username", "admin"}, {"credential", "bad"}});
    auto r1 = gate.Process(state, ok_req, 1);
    assert(r1.response.code == ProtocolErrorCode::Ok);
    assert(state.authenticated);
    auto r2 = gate.Process(state, bad_req, 1);
    assert(r2.handled);
    assert(r2.response.code == ProtocolErrorCode::Unauthorized);
    assert(state.authenticated);  // no downgrade
}

void test_gate_authenticated_allows_placeholder_type() {
    AuthGate gate = MakeGate();
    ConnectionAuthState state;
    state.authenticated = true;
    auto req = MakeRequest("r1", "command.exec", nlohmann::json::object());
    auto res = gate.Process(state, req, 1);
    assert(!res.handled);
}

void test_gate_no_sensitive_data_in_response() {
    AuthGate gate = MakeGate();
    ConnectionAuthState state;
    const std::string secret = "s3cret";
    const std::string user = "admin";
    auto req = MakeRequest("r1", "auth.login", nlohmann::json{{"username", user}, {"credential", "wrong"}});
    auto res = gate.Process(state, req, 1);
    auto bytes = ProtocolCodec{}.serialize_response(res.response);
    assert(bytes.ok());
    std::string body(bytes.value->size(), '\0');
    for (size_t i = 0; i < bytes.value->size(); ++i) {
        body[i] = static_cast<char>(std::to_integer<unsigned char>((*bytes.value)[i]));
    }
    // credential must not appear; username also not echoed in error response
    assert(body.find(secret) == std::string::npos);
    assert(body.find("wrong") == std::string::npos);
}

void test_gate_logs_metadata_only() {
    TestLogger logger;
    AuthGate gate = MakeGate(&logger);
    ConnectionAuthState state;

    auto ok_req = MakeRequest("r1", "auth.login", nlohmann::json{{"username", "admin"}, {"credential", "s3cret"}});
    (void)gate.Process(state, ok_req, 9);
    auto bad_req = MakeRequest("r2", "auth.login", nlohmann::json{{"username", "admin"}, {"credential", "bad"}});
    (void)gate.Process(state, bad_req, 9);
    ConnectionAuthState unauth;
    auto rej_req = MakeRequest("r3", "command.exec", nlohmann::json::object());
    (void)gate.Process(unauth, rej_req, 9);

    assert(!logger.entries.empty());
    for (const auto& e : logger.entries) {
        assert(e.message.find("s3cret") == std::string::npos);
        assert(e.message.find("bad") == std::string::npos);
        assert(e.message.find("admin") == std::string::npos); // username not logged
        assert(Contains(e.message, "event="));
        assert(Contains(e.message, "conn_id=9"));
        assert(Contains(e.message, "code="));
    }
}

void test_gate_logger_nullptr_safe() {
    AuthGate gate = MakeGate(nullptr);
    ConnectionAuthState state;
    auto req = MakeRequest("r1", "auth.login", nlohmann::json{{"username", "admin"}, {"credential", "s3cret"}});
    auto ok = gate.Process(state, req, 1);
    assert(ok.response.code == ProtocolErrorCode::Ok);
    auto bad = MakeRequest("r2", "auth.login", nlohmann::json{{"username", "admin"}, {"credential", "x"}});
    auto rej = gate.Process(state, bad, 1);
    assert(rej.response.code == ProtocolErrorCode::Unauthorized);
    ConnectionAuthState unauth;
    auto cmd = MakeRequest("r3", "command.exec", nlohmann::json::object());
    auto denied = gate.Process(unauth, cmd, 1);
    assert(denied.response.code == ProtocolErrorCode::Unauthorized);
}

void test_gate_fail_count_increments() {
    AuthGate gate = MakeGate();
    ConnectionAuthState state;
    for (std::uint32_t i = 1; i <= 4; ++i) {
        auto res = gate.Process(state, WrongLogin("w" + std::to_string(i)), 1);
        assert(res.handled);
        assert(res.response.code == ProtocolErrorCode::Unauthorized);
        assert(!res.close_after_send);
        assert(state.auth_failures == i);
    }
    assert(!state.authenticated);
}

void test_gate_fail_threshold_closes() {
    AuthGate gate = MakeGate();
    ConnectionAuthState state;
    for (std::uint32_t i = 1; i < kMaxAuthFailures; ++i) {
        auto res = gate.Process(state, WrongLogin("w" + std::to_string(i)), 2);
        assert(!res.close_after_send);
    }
    auto res = gate.Process(state, WrongLogin("w5"), 2);
    assert(res.handled);
    assert(res.response.code == ProtocolErrorCode::Unauthorized);
    assert(res.close_after_send);
    assert(state.auth_failures == kMaxAuthFailures);
    assert(!state.authenticated);
}

void test_gate_fail_response_identical() {
    AuthGate gate = MakeGate();
    ConnectionAuthState state;
    auto first = gate.Process(state, WrongLogin("same"), 3);
    assert(first.handled);
    for (std::uint32_t i = 2; i < kMaxAuthFailures; ++i) {
        (void)gate.Process(state, WrongLogin("same"), 3);
    }
    auto fifth = gate.Process(state, WrongLogin("same"), 3);
    assert(fifth.close_after_send);
    assert(first.response.v == fifth.response.v);
    assert(first.response.id == fifth.response.id);
    assert(first.response.ok == fifth.response.ok);
    assert(first.response.code == fifth.response.code);
    assert(first.response.msg == fifth.response.msg);
    assert(first.response.data == fifth.response.data);
    assert(first.response.error == fifth.response.error);
}

void test_gate_fail_flag_sticky_beyond_threshold() {
    AuthGate gate = MakeGate();
    ConnectionAuthState state;
    for (std::uint32_t i = 1; i <= kMaxAuthFailures; ++i) {
        (void)gate.Process(state, WrongLogin("w" + std::to_string(i)), 4);
    }
    for (int i = 0; i < 2; ++i) {
        auto res = gate.Process(state, WrongLogin("extra"), 4);
        assert(res.handled);
        assert(res.response.code == ProtocolErrorCode::Unauthorized);
        assert(res.close_after_send);
    }
}

void test_gate_success_resets_fail_count() {
    TestLogger logger;
    AuthGate gate = MakeGate(&logger);
    ConnectionAuthState state;
    for (std::uint32_t i = 1; i < kMaxAuthFailures; ++i) {
        (void)gate.Process(state, WrongLogin("w" + std::to_string(i)), 5);
    }
    assert(state.auth_failures == kMaxAuthFailures - 1);
    auto ok = gate.Process(state, OkLogin("ok"), 5);
    assert(ok.handled);
    assert(ok.response.code == ProtocolErrorCode::Ok);
    assert(!ok.close_after_send);
    assert(state.authenticated);
    assert(state.auth_failures == 0);
    // Authenticated branch: failures neither accumulate nor reset (already 0).
    auto bad_after = gate.Process(state, WrongLogin("w-after"), 5);
    assert(bad_after.response.code == ProtocolErrorCode::Unauthorized);
    assert(!bad_after.close_after_send);
    assert(state.auth_failures == 0);
    assert(state.authenticated);
}

void test_gate_invalid_format_not_counted() {
    AuthGate gate = MakeGate();
    ConnectionAuthState state;
    for (int i = 0; i < 6; ++i) {
        auto req = MakeRequest("bad" + std::to_string(i), "auth.login", nlohmann::json{{"username", "admin"}});
        auto res = gate.Process(state, req, 6);
        assert(res.handled);
        assert(res.response.code == ProtocolErrorCode::InvalidRequest);
        assert(!res.close_after_send);
        assert(state.auth_failures == 0);
    }
}

void test_gate_non_auth_request_not_counted() {
    AuthGate gate = MakeGate();
    ConnectionAuthState state;
    for (int i = 0; i < 6; ++i) {
        auto req = MakeRequest("c" + std::to_string(i), "command.exec", nlohmann::json::object());
        auto res = gate.Process(state, req, 7);
        assert(res.handled);
        assert(res.response.code == ProtocolErrorCode::Unauthorized);
        assert(!res.close_after_send);
        assert(state.auth_failures == 0);
    }
    assert(!state.authenticated);
}

void test_gate_authenticated_bad_login_not_counted() {
    AuthGate gate = MakeGate();
    ConnectionAuthState state;
    auto ok = gate.Process(state, OkLogin("ok"), 8);
    assert(ok.response.code == ProtocolErrorCode::Ok);
    for (int i = 0; i < 6; ++i) {
        auto res = gate.Process(state, WrongLogin("bad" + std::to_string(i)), 8);
        assert(res.handled);
        assert(res.response.code == ProtocolErrorCode::Unauthorized);
        assert(!res.close_after_send);
    }
    assert(state.authenticated);
    assert(state.auth_failures == 0);
    auto allowed = gate.Process(state, MakeRequest("p", "ping", nlohmann::json::object()), 8);
    assert(!allowed.handled);
}

void test_gate_fail_count_isolated_per_connection() {
    AuthGate gate = MakeGate();
    ConnectionAuthState a;
    ConnectionAuthState b;
    for (std::uint32_t i = 1; i <= 4; ++i) {
        (void)gate.Process(a, WrongLogin("a" + std::to_string(i)), 9);
    }
    auto b_res = gate.Process(b, WrongLogin("b1"), 10);
    assert(b_res.response.code == ProtocolErrorCode::Unauthorized);
    assert(!b_res.close_after_send);
    assert(a.auth_failures == 4);
    assert(b.auth_failures == 1);
}

void test_gate_threshold_constant() {
    assert(kMaxAuthFailures == 5);
}

void test_gate_lockout_log_fields() {
    TestLogger logger;
    AuthGate gate = MakeGate(&logger);
    ConnectionAuthState state;
    for (std::uint32_t i = 1; i <= kMaxAuthFailures; ++i) {
        (void)gate.Process(state, WrongLogin("lock" + std::to_string(i)), 11);
    }
    bool saw_fails5 = false;
    bool saw_lockout = false;
    for (const auto& e : logger.entries) {
        if (Contains(e.message, "event=auth_login") && Contains(e.message, "fails=5")) {
            saw_fails5 = true;
        }
        if (Contains(e.message, "event=auth_lockout")) {
            saw_lockout = true;
            assert(Contains(e.message, "conn_id=11"));
            assert(Contains(e.message, "request_id=lock5"));
            assert(Contains(e.message, "type=auth.login"));
            assert(Contains(e.message, "code=UNAUTHORIZED"));
            assert(Contains(e.message, "reason=auth_failure_limit"));
            assert(Contains(e.message, "fails=5"));
        }
        assert(e.message.find("admin") == std::string::npos);
        assert(e.message.find("s3cret") == std::string::npos);
        assert(e.message.find("bad") == std::string::npos);
        assert(e.message.find("payload=") == std::string::npos);
    }
    assert(saw_fails5);
    assert(saw_lockout);
}

void test_gate_lockout_logger_nullptr() {
    AuthGate gate = MakeGate(nullptr);
    ConnectionAuthState state;
    for (std::uint32_t i = 1; i <= kMaxAuthFailures; ++i) {
        auto res = gate.Process(state, WrongLogin("w" + std::to_string(i)), 12);
        assert(res.handled);
    }
    auto last = gate.Process(state, WrongLogin("w6"), 12);
    assert(last.close_after_send);
}

void test_auth_login_registered_in_protocol_codec() {
    ProtocolCodec codec;
    assert(codec.is_known_type("auth.login"));
}

void test_gate_mtls_preauth_allows_business_request() {
    AuthGate gate = MakeGate();
    ConnectionAuthState state;
    state.authenticated = true;
    state.auth_source = actuator::auth::AuthSource::Mtls;
    state.peer_identity = "client-1";
    auto req = MakeRequest("r1", "command.exec", nlohmann::json::object());
    auto res = gate.Process(state, req, 1);
    assert(!res.handled);
    assert(state.authenticated);
    assert(state.auth_source == actuator::auth::AuthSource::Mtls);
}

void test_gate_mtls_preauth_auth_login_success_keeps_source() {
    AuthGate gate = MakeGate();
    ConnectionAuthState state;
    state.authenticated = true;
    state.auth_source = actuator::auth::AuthSource::Mtls;
    state.auth_failures = 3;  // should remain unchanged
    state.peer_identity = "client-1";
    auto req = OkLogin("r1");
    auto res = gate.Process(state, req, 1);
    assert(res.handled);
    assert(res.response.code == ProtocolErrorCode::Ok);
    assert(state.authenticated);
    assert(state.auth_source == actuator::auth::AuthSource::Mtls);
    assert(state.auth_failures == 3);
    assert(state.peer_identity == "client-1");
}

void test_gate_mtls_preauth_auth_login_wrong_cred_no_downgrade_no_lockout() {
    AuthGate gate = MakeGate();
    ConnectionAuthState state;
    state.authenticated = true;
    state.auth_source = actuator::auth::AuthSource::Mtls;
    state.peer_identity = "client-1";
    for (int i = 0; i < 10; ++i) {
        auto res = gate.Process(state, WrongLogin("w" + std::to_string(i)), 1);
        assert(res.handled);
        assert(res.response.code == ProtocolErrorCode::Unauthorized);
        assert(!res.close_after_send);
        assert(state.authenticated);
        assert(state.auth_source == actuator::auth::AuthSource::Mtls);
        assert(state.auth_failures == 0);
    }
}

void test_gate_mtls_preauth_auth_login_format_error_no_downgrade_no_count() {
    AuthGate gate = MakeGate();
    ConnectionAuthState state;
    state.authenticated = true;
    state.auth_source = actuator::auth::AuthSource::Mtls;
    state.peer_identity = "client-1";
    auto req = MakeRequest("r1", "auth.login", nlohmann::json{{"username", "admin"}}); // missing credential
    auto res = gate.Process(state, req, 1);
    assert(res.handled);
    assert(res.response.code == ProtocolErrorCode::InvalidRequest);
    assert(!res.close_after_send);
    assert(state.authenticated);
    assert(state.auth_source == actuator::auth::AuthSource::Mtls);
    assert(state.auth_failures == 0);
}

void test_authenticator_create_disabled() {
    auto auth = Authenticator::CreateDisabled();
    assert(auth.password_auth_enabled() == false);
    assert(auth.Verify("user", "cred") == false);
    assert(auth.Verify("", "") == false);
}

void test_gate_password_disabled_rejects_auth_login() {
    TestLogger logger;
    AuthGate gate = MakeDisabledGate(&logger);
    ConnectionAuthState state;
    state.authenticated = true;
    state.auth_source = actuator::auth::AuthSource::Mtls;
    state.peer_identity = "client-1";

    auto check = [&](const Request& req) {
        auto res = gate.Process(state, req, 10);
        assert(res.handled);
        assert(res.response.code == ProtocolErrorCode::Forbidden);
        assert(res.response.msg == "password authentication disabled");
        assert(res.response.error.has_value());
        assert(res.response.error->is_object());
        assert(res.response.error->empty());
        assert(res.response.data.is_object());
        assert(res.close_after_send == false);
    };

    check(MakeRequest("r1", "auth.login", nlohmann::json{{"username", "admin"}, {"credential", "s3cret"}}));
    check(MakeRequest("r2", "auth.login", nlohmann::json{{"username", "admin"}, {"credential", "wrong"}}));
    check(MakeRequest("r3", "auth.login", nlohmann::json{{"username", "admin"}})); // missing field
    assert(state.authenticated == true);
    assert(state.auth_source == actuator::auth::AuthSource::Mtls);
    assert(state.auth_failures == 0);
}

void test_gate_password_disabled_unauth_auth_login_forbidden_no_lockout() {
    TestLogger logger;
    AuthGate gate = MakeDisabledGate(&logger);

    auto run_case = [&](const Request& req) {
        ConnectionAuthState state;
        state.authenticated = false;
        state.auth_failures = 0;
        state.auth_source = actuator::auth::AuthSource::None;
        auto res = gate.Process(state, req, 11);
        assert(res.handled == true);
        assert(res.response.code == ProtocolErrorCode::Forbidden);
        assert(res.response.msg == "password authentication disabled");
        assert(res.response.error.has_value());
        assert(res.response.error->is_object());
        assert(res.response.error->empty());
        assert(res.close_after_send == false);
        assert(state.auth_failures == 0);
        assert(state.authenticated == false);
        assert(state.auth_source == actuator::auth::AuthSource::None);
    };

    run_case(MakeRequest("f1", "auth.login", nlohmann::json{{"username", "admin"}})); // format error
    run_case(MakeRequest("f2", "auth.login", nlohmann::json{{"username", "admin"}, {"credential", "wrong"}}));
    run_case(MakeRequest("f3", "auth.login", nlohmann::json{{"username", "admin"}, {"credential", "s3cret"}}));

    bool saw_reason = false;
    for (const auto& e : logger.entries) {
        if (Contains(e.message, "reason=password_auth_disabled")) saw_reason = true;
        assert(e.message.find("fails=") == std::string::npos);
        assert(e.message.find("auth_lockout") == std::string::npos);
        assert(e.message.find("payload=") == std::string::npos);
        assert(e.message.find("admin") == std::string::npos);
        assert(e.message.find("s3cret") == std::string::npos);
        assert(e.message.find("wrong") == std::string::npos);
    }
    assert(saw_reason);
}

void test_gate_password_disabled_does_not_count_lockout() {
    TestLogger logger;
    AuthGate gate = MakeDisabledGate(&logger);
    ConnectionAuthState state;
    for (int i = 0; i < 10; ++i) {
        auto res = gate.Process(state, WrongLogin("w" + std::to_string(i)), 12);
        assert(res.handled);
        assert(res.response.code == ProtocolErrorCode::Forbidden);
        assert(res.close_after_send == false);
        assert(state.auth_failures == 0);
    }
    for (const auto& e : logger.entries) {
        assert(e.message.find("auth_lockout") == std::string::npos);
        assert(e.message.find("fails=") == std::string::npos);
    }
}

void test_gate_password_disabled_does_not_downgrade_mtls() {
    AuthGate gate = MakeDisabledGate();
    ConnectionAuthState state;
    state.authenticated = true;
    state.auth_source = actuator::auth::AuthSource::Mtls;
    state.peer_identity = "client-1";
    auto res = gate.Process(state, MakeRequest("r1", "auth.login", nlohmann::json{{"username", "admin"}}), 13);
    assert(res.handled);
    assert(res.response.code == ProtocolErrorCode::Forbidden);
    assert(res.response.msg == "password authentication disabled");
    assert(state.authenticated == true);
    assert(state.auth_source == actuator::auth::AuthSource::Mtls);
    assert(state.peer_identity == "client-1");
}

void test_gate_password_disabled_unauth_business_rejected() {
    AuthGate gate = MakeDisabledGate();
    ConnectionAuthState state;
    auto res = gate.Process(state, MakeRequest("r1", "command.exec", nlohmann::json::object()), 14);
    assert(res.handled);
    assert(res.response.code == ProtocolErrorCode::Unauthorized);
}

void test_gate_password_disabled_mtls_business_allowed() {
    AuthGate gate = MakeDisabledGate();
    ConnectionAuthState state;
    state.authenticated = true;
    state.auth_source = actuator::auth::AuthSource::Mtls;
    state.peer_identity = "client-1";
    auto res = gate.Process(state, MakeRequest("r1", "command.exec", nlohmann::json::object()), 15);
    assert(!res.handled);
}

void test_gate_password_disabled_log_no_sensitive() {
    TestLogger logger;
    AuthGate gate = MakeDisabledGate(&logger);
    ConnectionAuthState state;
    auto req = MakeRequest("r1", "auth.login",
                           nlohmann::json{{"username", "admin"}, {"credential", "s3cret"}});
    auto res = gate.Process(state, req, 16);
    assert(res.response.code == ProtocolErrorCode::Forbidden);
    bool saw_reason = false;
    for (const auto& e : logger.entries) {
        if (Contains(e.message, "reason=password_auth_disabled")) saw_reason = true;
        assert(e.message.find("admin") == std::string::npos);
        assert(e.message.find("s3cret") == std::string::npos);
        assert(e.message.find("payload=") == std::string::npos);
    }
    assert(saw_reason);
}

}  // namespace

int main() {
    test_secure_equal_same_returns_true();
    test_secure_equal_diff_content_returns_false();
    test_secure_equal_diff_length_returns_false();
    test_secure_equal_empty();
    test_secure_equal_same_prefix();
    test_auth_config_validate_rejects_empty();
    test_auth_config_validate_rejects_oversized();
    test_auth_config_validate_rejects_control_chars();
    test_auth_config_validate_rejects_invalid_limits();
    test_authenticator_create_fails_fast();
    test_authenticator_create_success();
    test_authenticator_verify_success();
    test_authenticator_verify_wrong_credential();
    test_authenticator_verify_wrong_username();
    test_authenticator_verify_no_early_return_observable_contract();
    test_gate_rejects_unauthenticated_non_login();
    test_gate_allows_auth_login_when_unauthenticated();
    test_gate_login_success_sets_state();
    test_gate_login_failure_keeps_unauthenticated();
    test_gate_login_invalid_payload();
    test_gate_login_rejects_control_chars_in_payload();
    test_gate_rejects_unknown_payload_field_safe();
    test_gate_repeat_login_idempotent_success();
    test_gate_repeat_login_invalid_does_not_downgrade();
    test_gate_authenticated_allows_placeholder_type();
    test_gate_no_sensitive_data_in_response();
    test_gate_logs_metadata_only();
    test_gate_logger_nullptr_safe();
    test_gate_fail_count_increments();
    test_gate_fail_threshold_closes();
    test_gate_fail_response_identical();
    test_gate_fail_flag_sticky_beyond_threshold();
    test_gate_success_resets_fail_count();
    test_gate_invalid_format_not_counted();
    test_gate_non_auth_request_not_counted();
    test_gate_authenticated_bad_login_not_counted();
    test_gate_fail_count_isolated_per_connection();
    test_gate_threshold_constant();
    test_gate_lockout_log_fields();
    test_gate_lockout_logger_nullptr();
    test_auth_login_registered_in_protocol_codec();
    test_gate_mtls_preauth_allows_business_request();
    test_gate_mtls_preauth_auth_login_success_keeps_source();
    test_gate_mtls_preauth_auth_login_wrong_cred_no_downgrade_no_lockout();
    test_gate_mtls_preauth_auth_login_format_error_no_downgrade_no_count();
    test_authenticator_create_disabled();
    test_gate_password_disabled_rejects_auth_login();
    test_gate_password_disabled_unauth_auth_login_forbidden_no_lockout();
    test_gate_password_disabled_does_not_count_lockout();
    test_gate_password_disabled_does_not_downgrade_mtls();
    test_gate_password_disabled_unauth_business_rejected();
    test_gate_password_disabled_mtls_business_allowed();
    test_gate_password_disabled_log_no_sensitive();
    return 0;
}