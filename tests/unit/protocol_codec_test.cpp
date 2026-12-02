#include "protocol/protocol_codec.hpp"

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

using actuator::protocol::ErrorCodeString;
using actuator::protocol::ProtocolCodec;
using actuator::protocol::ProtocolErrorCode;
using actuator::protocol::ProtocolLimits;
using actuator::protocol::Request;
using actuator::protocol::Response;

std::vector<std::byte> Bytes(std::string_view s) {
    std::vector<std::byte> out(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        out[i] = static_cast<std::byte>(static_cast<unsigned char>(s[i]));
    }
    return out;
}

std::string ToString(const std::vector<std::byte>& b) {
    std::string s(b.size(), '\0');
    for (size_t i = 0; i < b.size(); ++i) {
        s[i] = static_cast<char>(std::to_integer<unsigned char>(b[i]));
    }
    return s;
}

nlohmann::json ParseJsonBytes(const std::vector<std::byte>& b) {
    return nlohmann::json::parse(ToString(b));
}

void test_error_code_string_stable() {
    assert(ErrorCodeString(ProtocolErrorCode::Ok) == "OK");
    assert(ErrorCodeString(ProtocolErrorCode::InvalidJson) == "INVALID_JSON");
    assert(ErrorCodeString(ProtocolErrorCode::InvalidRequest) == "INVALID_REQUEST");
    assert(ErrorCodeString(ProtocolErrorCode::UnsupportedVersion) == "UNSUPPORTED_VERSION");
    assert(ErrorCodeString(ProtocolErrorCode::UnknownType) == "UNKNOWN_TYPE");
    assert(ErrorCodeString(ProtocolErrorCode::LimitExceeded) == "LIMIT_EXCEEDED");
    assert(ErrorCodeString(ProtocolErrorCode::Unauthorized) == "UNAUTHORIZED");
    assert(ErrorCodeString(ProtocolErrorCode::Forbidden) == "FORBIDDEN");
    assert(ErrorCodeString(ProtocolErrorCode::NotFound) == "NOT_FOUND");
    assert(ErrorCodeString(ProtocolErrorCode::Conflict) == "CONFLICT");
    assert(ErrorCodeString(ProtocolErrorCode::Timeout) == "TIMEOUT");
    assert(ErrorCodeString(ProtocolErrorCode::ExecFailed) == "EXEC_FAILED");
    assert(ErrorCodeString(ProtocolErrorCode::Busy) == "BUSY");
    assert(ErrorCodeString(ProtocolErrorCode::InternalError) == "INTERNAL_ERROR");

    assert(actuator::protocol::ErrorCodeMessage(ProtocolErrorCode::Timeout) == "command execution timeout");
    assert(actuator::protocol::ErrorCodeMessage(ProtocolErrorCode::ExecFailed) == "command execution failed");
    assert(actuator::protocol::ErrorCodeMessage(ProtocolErrorCode::Busy) == "server busy");
}

void test_parse_valid_request_minimal() {
    ProtocolCodec codec;
    auto body = Bytes(R"({"v":1,"id":"r1","type":"command.exec","payload":{}})");
    auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
    assert(r.ok());
    assert(r.value.has_value());
    assert(r.value->v == 1);
    assert(r.value->id == "r1");
    assert(r.value->type == "command.exec");
    assert(r.value->payload.is_object());
    assert(r.value->payload.empty());
    assert(!r.value->auth.has_value());
}

void test_parse_valid_request_with_auth() {
    ProtocolCodec codec;
    auto body = Bytes(R"({"v":1,"id":"r2","type":"command.exec","payload":{"cmd":"ls"},"auth":{"token":"secret"}})");
    auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
    assert(r.ok());
    assert(r.value->auth.has_value());
    assert((*r.value->auth)["token"] == "secret");
    assert(r.value->payload["cmd"] == "ls");
}

void test_parse_ignores_unknown_top_level_fields() {
    ProtocolCodec codec;
    auto body = Bytes(R"({"v":1,"id":"r3","type":"command.exec","payload":{},"extra":"ignore","x":1})");
    auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
    assert(r.ok());
    assert(r.value->id == "r3");
}

void test_serialize_ok_response() {
    ProtocolCodec codec;
    auto resp = codec.make_ok("r1", nlohmann::json{{"result", "ok"}});
    auto bytes = codec.serialize_response(resp);
    assert(bytes.ok());
    auto j = ParseJsonBytes(*bytes.value);
    assert(j["v"] == 1);
    assert(j["id"] == "r1");
    assert(j["ok"] == true);
    assert(j["code"] == "OK");
    assert(j["msg"] == "ok");
    assert(j["data"]["result"] == "ok");
}

void test_serialize_error_response() {
    ProtocolCodec codec;
    auto resp = codec.make_error("r1", ProtocolErrorCode::InvalidRequest, "missing required field: type", "type");
    auto bytes = codec.serialize_response(resp);
    assert(bytes.ok());
    auto j = ParseJsonBytes(*bytes.value);
    assert(j["v"] == 1);
    assert(j["id"] == "r1");
    assert(j["ok"] == false);
    assert(j["code"] == "INVALID_REQUEST");
    assert(j["msg"] == "missing required field: type");
    assert(j["error"]["field"] == "type");
}

void test_reject_invalid_json() {
    ProtocolCodec codec;
    auto body = Bytes("{not-json");
    auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
    assert(!r.ok());
    assert(r.error.code == ProtocolErrorCode::InvalidJson);
    assert(r.error.request_id.empty());
}

void test_reject_non_object_top_level() {
    ProtocolCodec codec;
    auto body = Bytes(R"([1,2,3])");
    auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
    assert(!r.ok());
    assert(r.error.code == ProtocolErrorCode::InvalidRequest);
    assert(r.error.request_id.empty());
}

void test_reject_missing_required_fields() {
    ProtocolCodec codec;
    {
        auto body = Bytes(R"({"id":"r1","type":"command.exec","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::InvalidRequest);
        assert(r.error.request_id == "r1");
    }
    {
        auto body = Bytes(R"({"v":1,"type":"command.exec","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::InvalidRequest);
        assert(r.error.request_id.empty());
    }
    {
        auto body = Bytes(R"({"v":1,"id":"r1","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::InvalidRequest);
        assert(r.error.request_id == "r1");
    }
    {
        auto body = Bytes(R"({"v":1,"id":"r1","type":"command.exec"})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::InvalidRequest);
        assert(r.error.request_id == "r1");
    }
}

void test_reject_wrong_field_types() {
    ProtocolCodec codec;
    {
        auto body = Bytes(R"({"v":"1","id":"r1","type":"command.exec","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::InvalidRequest);
    }
    {
        auto body = Bytes(R"({"v":1,"id":1,"type":"command.exec","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::InvalidRequest);
        assert(r.error.request_id.empty());
    }
    {
        auto body = Bytes(R"({"v":1,"id":"r1","type":"command.exec","payload":[]})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::InvalidRequest);
        assert(r.error.request_id == "r1");
    }
    {
        auto body = Bytes(R"({"v":1,"id":"r1","type":"command.exec","payload":{},"auth":"bad"})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::InvalidRequest);
        assert(r.error.request_id == "r1");
    }
}

void test_reject_unsupported_version() {
    ProtocolCodec codec;
    auto body = Bytes(R"({"v":2,"id":"r1","type":"command.exec","payload":{}})");
    auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
    assert(!r.ok());
    assert(r.error.code == ProtocolErrorCode::UnsupportedVersion);
    assert(r.error.request_id == "r1");
}

void test_reject_unknown_type() {
    ProtocolCodec codec;
    auto body = Bytes(R"({"v":1,"id":"r1","type":"unknown.type","payload":{}})");
    auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
    assert(!r.ok());
    assert(r.error.code == ProtocolErrorCode::UnknownType);
    assert(r.error.request_id == "r1");
}

void test_reject_empty_id_or_type() {
    ProtocolCodec codec;
    {
        auto body = Bytes(R"({"v":1,"id":"","type":"command.exec","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::InvalidRequest);
        assert(r.error.request_id.empty());
    }
    {
        auto body = Bytes(R"({"v":1,"id":"r1","type":"","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::InvalidRequest);
        assert(r.error.request_id == "r1");
    }
}

void test_reject_oversized_id_type() {
    ProtocolCodec codec;
    {
        std::string long_id(129, 'a');
        std::string json = std::string("{\"v\":1,\"id\":\"") + long_id + "\",\"type\":\"command.exec\",\"payload\":{}}";
        auto body = Bytes(json);
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::LimitExceeded);
        assert(r.error.request_id.empty());
    }
    {
        std::string long_type(129, 't');
        std::string json = std::string("{\"v\":1,\"id\":\"r1\",\"type\":\"") + long_type + "\",\"payload\":{}}";
        auto body = Bytes(json);
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::LimitExceeded);
        assert(r.error.request_id == "r1");
    }
}

void test_reject_excessive_depth() {
    ProtocolLimits limits;
    limits.max_depth = 3;
    ProtocolCodec codec(limits);
    // depth 1: root obj, depth 2: payload obj, depth 3: inner obj, depth 4: too deep
    auto body = Bytes(R"({"v":1,"id":"r1","type":"command.exec","payload":{"a":{"b":{"c":1}}}})");
    auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
    assert(!r.ok());
    assert(r.error.code == ProtocolErrorCode::LimitExceeded);
    assert(r.error.request_id == "r1");
}

void test_reject_excessive_members_or_nodes() {
    {
        ProtocolLimits limits;
        limits.max_object_members = 2;
        ProtocolCodec codec(limits);
        auto body = Bytes(R"({"v":1,"id":"r1","type":"command.exec","payload":{},"extra":1})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::LimitExceeded);
    }
    {
        ProtocolLimits limits;
        limits.max_array_elements = 2;
        ProtocolCodec codec(limits);
        auto body = Bytes(R"({"v":1,"id":"r1","type":"command.exec","payload":{"arr":[1,2,3]}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::LimitExceeded);
    }
    {
        ProtocolLimits limits;
        limits.max_total_nodes = 5; // root, v, id, type, payload = 5, payload child pushes over
        ProtocolCodec codec(limits);
        auto body = Bytes(R"({"v":1,"id":"r1","type":"command.exec","payload":{"a":1}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::LimitExceeded);
    }
}

void test_parse_error_does_not_echo_payload() {
    ProtocolCodec codec;
    const std::string secret = "SUPER_SECRET_AUTH_TOKEN";
    std::string json = std::string("{\"v\":1,\"id\":\"r1\",\"type\":\"unknown.type\",\"payload\":{\"p\":\"") + secret +
                       "\"},\"auth\":{\"token\":\"" + secret + "\"}}";
    auto body = Bytes(json);
    auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
    assert(!r.ok());
    assert(r.error.code == ProtocolErrorCode::UnknownType);
    assert(r.error.msg.find(secret) == std::string::npos);
    assert(r.error.field.find(secret) == std::string::npos);
    assert(r.error.request_id.find(secret) == std::string::npos);

    auto resp = codec.make_error(r.error.request_id, r.error.code, r.error.msg, r.error.field);
    auto bytes = codec.serialize_response(resp);
    assert(bytes.ok());
    auto out = ToString(*bytes.value);
    assert(out.find(secret) == std::string::npos);
}

void test_error_response_echoes_safe_request_id() {
    ProtocolCodec codec;
    // unknown type
    {
        auto body = Bytes(R"({"v":1,"id":"id-ok","type":"no.such.type","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::UnknownType);
        assert(r.error.request_id == "id-ok");
        auto resp = codec.make_error(r.error.request_id, r.error.code, r.error.msg, r.error.field);
        assert(resp.id == "id-ok");
    }
    // unsupported version
    {
        auto body = Bytes(R"({"v":2,"id":"id-v2","type":"command.exec","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::UnsupportedVersion);
        assert(r.error.request_id == "id-v2");
    }
    // missing type but id valid
    {
        auto body = Bytes(R"({"v":1,"id":"id-missing-type","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::InvalidRequest);
        assert(r.error.request_id == "id-missing-type");
    }
    // missing payload but id valid
    {
        auto body = Bytes(R"({"v":1,"id":"id-missing-payload","type":"command.exec"})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::InvalidRequest);
        assert(r.error.request_id == "id-missing-payload");
    }
}

void test_error_response_omits_unsafe_request_id() {
    ProtocolCodec codec;
    {
        auto body = Bytes(R"({"v":1,"id":123,"type":"command.exec","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.request_id.empty());
    }
    {
        auto body = Bytes(R"({"v":1,"id":"","type":"command.exec","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.request_id.empty());
    }
    {
        std::string long_id(129, 'x');
        std::string json = std::string("{\"v\":1,\"id\":\"") + long_id + "\",\"type\":\"command.exec\",\"payload\":{}}";
        auto body = Bytes(json);
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.request_id.empty());
    }
    {
        auto body = Bytes(std::string("{\"v\":1,\"id\":\"bad\nid\",\"type\":\"command.exec\",\"payload\":{}}"));
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.request_id.empty());
    }
    {
        auto body = Bytes("not json");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.request_id.empty());
    }
    {
        auto body = Bytes(R"([1,2,3])");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.request_id.empty());
    }
}

void test_serialize_internal_error_fallback() {
    ProtocolCodec codec;
    // Force serialization failure by injecting invalid UTF-8 into msg.
    Response resp = codec.make_error("r1", ProtocolErrorCode::InvalidRequest, "bad", "");
    resp.msg = std::string("bad\xff", 4);
    auto bytes = codec.serialize_response(resp);
    // serialize_response should catch and return Fail(InternalError)
    assert(!bytes.ok());
    assert(bytes.error.code == ProtocolErrorCode::InternalError);

    // encode_error_response must always return encodable bytes
    auto fallback = codec.encode_error_response("r1", ProtocolErrorCode::InvalidRequest, std::string("bad\xff", 4), "");
    auto j = ParseJsonBytes(fallback);
    assert(j["ok"] == false);
    assert(j["code"] == "INTERNAL_ERROR");
    assert(j["id"] == "");
}

void test_parse_request_catches_exceptions() {
    ProtocolCodec codec;
    // Adversarial inputs should not throw across API boundary.
    const std::vector<std::string> inputs = {
        "",
        "\xff\xfe\x00",
        "{",
        "{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{",
        std::string(1024 * 1024, 'a'),
    };
    for (const auto& s : inputs) {
        auto body = Bytes(s);
        try {
            auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
            assert(!r.ok());
            assert(r.error.msg.find("exception") == std::string::npos);
            assert(r.error.msg.find("what") == std::string::npos);
        } catch (...) {
            assert(false && "parse_request threw");
        }
    }
}

void test_make_error_prefers_explicit_id() {
    ProtocolCodec codec;
    auto resp = codec.make_error("safe-id", ProtocolErrorCode::UnknownType, "unknown type", "type");
    assert(resp.id == "safe-id");
    assert(resp.ok == false);
    assert(resp.code == ProtocolErrorCode::UnknownType);
    auto bytes = codec.serialize_response(resp);
    assert(bytes.ok());
    auto j = ParseJsonBytes(*bytes.value);
    assert(j["id"] == "safe-id");
}

void test_reject_utf8_invalid_bytes() {
    ProtocolCodec codec;
    std::string bad = "{\"v\":1,\"id\":\"r1\",\"type\":\"command.exec\",\"payload\":{\"x\":\"";
    bad += static_cast<char>(0xff);
    bad += "\"}}";
    auto body = Bytes(bad);
    auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
    assert(!r.ok());
    assert(r.error.code == ProtocolErrorCode::InvalidJson || r.error.code == ProtocolErrorCode::InvalidRequest);
}

void test_duplicate_key_policy() {
    ProtocolCodec codec;
    // Duplicate critical top-level key -> InvalidRequest (deterministic).
    {
        auto body = Bytes(R"({"v":1,"v":1,"id":"r1","type":"command.exec","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::InvalidRequest);
    }
    {
        // duplicate id: id is unsafe to echo
        auto body = Bytes(R"({"v":1,"id":"r1","id":"r2","type":"command.exec","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::InvalidRequest);
        assert(r.error.request_id.empty());
    }
    {
        // duplicate type but id safe
        auto body = Bytes(R"({"v":1,"id":"r1","type":"command.exec","type":"file.upload","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::InvalidRequest);
        assert(r.error.request_id == "r1");
    }
}

void test_boundary_limits_exact_and_plus_one() {
    // depth: root=1, payload=2, scalar/value node=3 ok; nested object value at 4 rejected
    {
        ProtocolLimits limits;
        limits.max_depth = 3;
        ProtocolCodec codec(limits);
        auto ok = Bytes(R"({"v":1,"id":"r1","type":"command.exec","payload":{"a":1}})");
        auto r1 = codec.parse_request(std::span<const std::byte>(ok.data(), ok.size()));
        assert(r1.ok());
        auto bad = Bytes(R"({"v":1,"id":"r1","type":"command.exec","payload":{"a":{"b":1}}})");
        auto r2 = codec.parse_request(std::span<const std::byte>(bad.data(), bad.size()));
        assert(!r2.ok());
        assert(r2.error.code == ProtocolErrorCode::LimitExceeded);
    }
    // id length
    {
        ProtocolLimits limits;
        limits.max_id_bytes = 3;
        ProtocolCodec codec(limits);
        auto ok = Bytes(R"({"v":1,"id":"abc","type":"command.exec","payload":{}})");
        assert(codec.parse_request(std::span<const std::byte>(ok.data(), ok.size())).ok());
        auto bad = Bytes(R"({"v":1,"id":"abcd","type":"command.exec","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(bad.data(), bad.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::LimitExceeded);
    }
    // type length
    {
        ProtocolLimits limits;
        limits.max_type_bytes = 4;
        ProtocolCodec codec(limits);
        auto ok = Bytes(R"({"v":1,"id":"r1","type":"ping","payload":{}})");
        assert(codec.parse_request(std::span<const std::byte>(ok.data(), ok.size())).ok());
        auto bad = Bytes(R"({"v":1,"id":"r1","type":"pingx","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(bad.data(), bad.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::LimitExceeded);
    }
}

void test_reject_control_chars_in_id_type() {
    ProtocolCodec codec;
    {
        auto body = Bytes(R"({"v":1,"id":"bad\u0001","type":"command.exec","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::InvalidRequest);
        assert(r.error.request_id.empty());
    }
    {
        auto body = Bytes(R"({"v":1,"id":"r1","type":"bad\u0009","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::InvalidRequest);
        assert(r.error.request_id == "r1");
    }
}

void test_reject_v_missing_or_wrong_type() {
    ProtocolCodec codec;
    {
        auto body = Bytes(R"({"id":"r1","type":"command.exec","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::InvalidRequest);
        assert(r.error.request_id == "r1");
    }
    {
        auto body = Bytes(R"({"v":"1","id":"r1","type":"command.exec","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::InvalidRequest);
    }
    {
        auto body = Bytes(R"({"v":0,"id":"r1","type":"command.exec","payload":{}})");
        auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
        assert(!r.ok());
        assert(r.error.code == ProtocolErrorCode::UnsupportedVersion);
        assert(r.error.request_id == "r1");
    }
}

void test_reject_payload_null() {
    ProtocolCodec codec;
    auto body = Bytes(R"({"v":1,"id":"r1","type":"command.exec","payload":null})");
    auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
    assert(!r.ok());
    assert(r.error.code == ProtocolErrorCode::InvalidRequest);
    assert(r.error.request_id == "r1");
}

void test_register_type_and_known_type() {
    ProtocolCodec codec;
    assert(codec.is_known_type("command.exec"));
    assert(codec.is_known_type("file.upload"));
    assert(codec.is_known_type("ping"));
    assert(codec.is_known_type("auth.login"));
    assert(!codec.is_known_type("custom.action"));
    codec.register_type("custom.action");
    assert(codec.is_known_type("custom.action"));
    auto body = Bytes(R"({"v":1,"id":"r1","type":"custom.action","payload":{}})");
    auto r = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
    assert(r.ok());
    assert(r.value->type == "custom.action");
}

void test_encode_error_response_always_bytes() {
    ProtocolCodec codec;
    auto bytes = codec.encode_error_response("r1", ProtocolErrorCode::UnknownType, "unknown type", "type");
    auto j = ParseJsonBytes(bytes);
    assert(j["ok"] == false);
    assert(j["code"] == "UNKNOWN_TYPE");
    assert(j["id"] == "r1");
}

}  // namespace

int main() {
    test_error_code_string_stable();
    test_parse_valid_request_minimal();
    test_parse_valid_request_with_auth();
    test_parse_ignores_unknown_top_level_fields();
    test_serialize_ok_response();
    test_serialize_error_response();
    test_reject_invalid_json();
    test_reject_non_object_top_level();
    test_reject_missing_required_fields();
    test_reject_wrong_field_types();
    test_reject_unsupported_version();
    test_reject_unknown_type();
    test_reject_empty_id_or_type();
    test_reject_oversized_id_type();
    test_reject_excessive_depth();
    test_reject_excessive_members_or_nodes();
    test_parse_error_does_not_echo_payload();
    test_error_response_echoes_safe_request_id();
    test_error_response_omits_unsafe_request_id();
    test_serialize_internal_error_fallback();
    test_parse_request_catches_exceptions();
    test_make_error_prefers_explicit_id();
    test_reject_utf8_invalid_bytes();
    test_duplicate_key_policy();
    test_boundary_limits_exact_and_plus_one();
    test_reject_control_chars_in_id_type();
    test_reject_v_missing_or_wrong_type();
    test_reject_payload_null();
    test_register_type_and_known_type();
    test_encode_error_response_always_bytes();
    return 0;
}
