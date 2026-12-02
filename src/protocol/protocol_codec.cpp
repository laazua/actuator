#include "protocol/protocol_codec.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <limits>
#include <stack>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace actuator::protocol {
namespace {

using Json = nlohmann::json;

[[nodiscard]] bool HasControlChars(std::string_view s) noexcept {
    for (unsigned char c : s) {
        if (c <= 0x1Fu || c == 0x7Fu) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] bool IsSafeId(std::string_view id, const ProtocolLimits& limits) noexcept {
    return !id.empty() && id.size() <= limits.max_id_bytes && !HasControlChars(id);
}

[[nodiscard]] std::vector<std::byte> ToBytes(const std::string& s) {
    std::vector<std::byte> out(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        out[i] = static_cast<std::byte>(static_cast<unsigned char>(s[i]));
    }
    return out;
}

[[nodiscard]] std::string BytesToString(std::span<const std::byte> body) {
    std::string s;
    s.resize(body.size());
    for (size_t i = 0; i < body.size(); ++i) {
        s[i] = static_cast<char>(std::to_integer<unsigned char>(body[i]));
    }
    return s;
}

[[nodiscard]] ProtocolError MakeError(ProtocolErrorCode code, std::string_view msg = {},
                                      std::string_view field = {}, std::string_view request_id = {}) {
    ProtocolError e;
    e.code = code;
    e.msg = msg.empty() ? std::string(ErrorCodeMessage(code)) : std::string(msg);
    e.field = std::string(field);
    e.request_id = std::string(request_id);
    return e;
}

[[nodiscard]] std::string BestEffortRequestId(const Json& root, const ProtocolLimits& limits) {
    if (!root.is_object()) {
        return {};
    }
    auto it = root.find("id");
    if (it == root.end() || !it->is_string()) {
        return {};
    }
    const std::string& id = it->get_ref<const std::string&>();
    if (!IsSafeId(id, limits)) {
        return {};
    }
    return id;
}

// SAX pre-pass: detect duplicate critical top-level keys in root object.
// Critical keys: v, id, type, payload, auth. Deterministic policy: any duplicate -> InvalidRequest.
class TopLevelDuplicateKeySax : public nlohmann::json_sax<Json> {
public:
    TopLevelDuplicateKeySax() = default;

    [[nodiscard]] bool duplicate_found() const noexcept { return duplicate_found_; }
    [[nodiscard]] bool id_duplicated() const noexcept { return id_duplicated_; }
    [[nodiscard]] bool parse_error_found() const noexcept { return parse_error_; }

    bool null() override { return handle_value(); }
    bool boolean(bool /*unused*/) override { return handle_value(); }
    bool number_integer(number_integer_t /*unused*/) override { return handle_value(); }
    bool number_unsigned(number_unsigned_t /*unused*/) override { return handle_value(); }
    bool number_float(number_float_t /*unused*/, const string_t& /*unused*/) override { return handle_value(); }
    bool string(string_t& /*unused*/) override { return handle_value(); }
    bool binary(binary_t& /*unused*/) override { return handle_value(); }
    bool start_object(std::size_t /*unused*/) override {
        ++depth_;
        if (depth_ == 1) {
            in_root_ = true;
        }
        return true;
    }
    bool key(string_t& k) override {
        if (in_root_ && depth_ == 1 && IsCritical(k)) {
            if (!seen_.insert(k).second) {
                duplicate_found_ = true;
                if (k == "id") {
                    id_duplicated_ = true;
                }
                return false;
            }
        }
        return true;
    }
    bool end_object() override {
        if (depth_ == 1) {
            in_root_ = false;
        }
        if (depth_ > 0) {
            --depth_;
        }
        return true;
    }
    bool start_array(std::size_t /*unused*/) override {
        ++depth_;
        return true;
    }
    bool end_array() override {
        if (depth_ > 0) {
            --depth_;
        }
        return true;
    }
    bool parse_error(std::size_t /*unused*/, const std::string& /*unused*/,
                     const nlohmann::detail::exception& /*unused*/) override {
        parse_error_ = true;
        return false;
    }

private:
    [[nodiscard]] static bool IsCritical(const std::string& k) {
        return k == "v" || k == "id" || k == "type" || k == "payload" || k == "auth";
    }

    [[nodiscard]] bool handle_value() const { return true; }

    int depth_ = 0;
    bool in_root_ = false;
    bool duplicate_found_ = false;
    bool id_duplicated_ = false;
    bool parse_error_ = false;
    std::unordered_set<std::string> seen_;
};

[[nodiscard]] bool CheckStructureLimits(const Json& root, const ProtocolLimits& limits) {
    struct Node {
        const Json* ptr;
        size_t depth;
    };

    std::stack<Node> st;
    st.push({&root, 1});
    size_t total_nodes = 0;

    while (!st.empty()) {
        auto cur = st.top();
        st.pop();
        ++total_nodes;
        if (total_nodes > limits.max_total_nodes) {
            return false;
        }
        if (cur.depth > limits.max_depth) {
            return false;
        }

        if (cur.ptr->is_object()) {
            const auto& obj = *cur.ptr;
            if (obj.size() > limits.max_object_members) {
                return false;
            }
            for (auto it = obj.begin(); it != obj.end(); ++it) {
                st.push({&(*it), cur.depth + 1});
            }
        } else if (cur.ptr->is_array()) {
            const auto& arr = *cur.ptr;
            if (arr.size() > limits.max_array_elements) {
                return false;
            }
            for (const auto& item : arr) {
                st.push({&item, cur.depth + 1});
            }
        }
    }
    return true;
}

[[nodiscard]] std::vector<std::byte> MinimalInternalErrorBytes() {
    const std::string s = "{\"v\":1,\"id\":\"\",\"ok\":false,\"code\":\"INTERNAL_ERROR\",\"msg\":\"internal error\"}";
    return ToBytes(s);
}

}  // namespace

ProtocolCodec::ProtocolCodec(ProtocolLimits limits) : limits_(limits) {
    known_types_.insert("command.exec");
    known_types_.insert("file.upload");
    known_types_.insert("ping");        // test/placeholder; not a production business type
    known_types_.insert("auth.login");  // F-005: authentication request
}

void ProtocolCodec::register_type(std::string type) {
    if (!type.empty()) {
        known_types_.insert(std::move(type));
    }
}

void ProtocolCodec::set_audit_logger(actuator::log::Logger* logger) noexcept {
    // Not thread-safe with parse_request; set during initialization/read-only phase.
    audit_logger_ = logger;
}

void ProtocolCodec::audit_parse_error(uint64_t conn_id, const ProtocolError& err) const {
    if (audit_logger_ == nullptr) {
        return;
    }
    const std::string req_id = err.request_id.empty() ? "<unknown>" : err.request_id;
    std::string msg = "event=protocol_error result=error conn_id=" + std::to_string(conn_id) +
                      " request_id=" + req_id +
                      " code=" + std::string(ErrorCodeString(err.code)) +
                      " stage=protocol_parse";
    audit_logger_->log(actuator::log::LogLevel::Warn, msg);
}

bool ProtocolCodec::is_known_type(std::string_view type) const {
    return known_types_.find(std::string(type)) != known_types_.end();
}

const ProtocolLimits& ProtocolCodec::limits() const noexcept {
    return limits_;
}

ProtocolResult<Request> ProtocolCodec::parse_request(std::span<const std::byte> body, uint64_t conn_id) const {
    auto fail = [this, conn_id](ProtocolError err) {
        audit_parse_error(conn_id, err);
        return ProtocolResult<Request>::Fail(std::move(err));
    };
    try {
        if (body.empty()) {
            return fail(MakeError(ProtocolErrorCode::InvalidJson, "empty body", "", ""));
        }

        const std::string input = BytesToString(body);
        Json root = Json::parse(input, nullptr, false);
        if (root.is_discarded()) {
            return fail(MakeError(ProtocolErrorCode::InvalidJson, "invalid json", "", ""));
        }

        // Best-effort id extraction from parsed root (safe only).
        const std::string request_id = BestEffortRequestId(root, limits_);

        // Duplicate critical top-level key detection (deterministic policy).
        TopLevelDuplicateKeySax sax;
        Json::sax_parse(input, &sax);
        std::string safe_request_id = request_id;
        if (sax.id_duplicated()) {
            safe_request_id.clear();
        }
        if (sax.duplicate_found()) {
            return fail(
                MakeError(ProtocolErrorCode::InvalidRequest, "duplicate top-level field", "", safe_request_id));
        }
        // If SAX reported parse error but DOM parse succeeded, treat as invalid JSON defensively.
        if (sax.parse_error_found()) {
            return fail(
                MakeError(ProtocolErrorCode::InvalidJson, "invalid json", "", safe_request_id));
        }

        if (!root.is_object()) {
            return fail(
                MakeError(ProtocolErrorCode::InvalidRequest, "request must be object", "", ""));
        }

        if (!CheckStructureLimits(root, limits_)) {
            return fail(
                MakeError(ProtocolErrorCode::LimitExceeded, "structure limit exceeded", "", safe_request_id));
        }

        // v
        auto v_it = root.find("v");
        if (v_it == root.end() || !v_it->is_number_integer()) {
            return fail(
                MakeError(ProtocolErrorCode::InvalidRequest, "invalid field: v", "v", safe_request_id));
        }
        const auto v = v_it->get<int>();
        if (v != kProtocolVersion) {
            return fail(
                MakeError(ProtocolErrorCode::UnsupportedVersion, "unsupported version", "v", safe_request_id));
        }

        // id
        auto id_it = root.find("id");
        if (id_it == root.end() || !id_it->is_string()) {
            return fail(
                MakeError(ProtocolErrorCode::InvalidRequest, "invalid field: id", "id", ""));
        }
        const std::string& id = id_it->get_ref<const std::string&>();
        if (id.empty() || HasControlChars(id)) {
            return fail(
                MakeError(ProtocolErrorCode::InvalidRequest, "invalid field: id", "id", ""));
        }
        if (id.size() > limits_.max_id_bytes) {
            return fail(
                MakeError(ProtocolErrorCode::LimitExceeded, "id too long", "id", ""));
        }

        // type
        auto type_it = root.find("type");
        if (type_it == root.end() || !type_it->is_string()) {
            return fail(
                MakeError(ProtocolErrorCode::InvalidRequest, "invalid field: type", "type", id));
        }
        const std::string& type = type_it->get_ref<const std::string&>();
        if (type.empty() || HasControlChars(type)) {
            return fail(
                MakeError(ProtocolErrorCode::InvalidRequest, "invalid field: type", "type", id));
        }
        if (type.size() > limits_.max_type_bytes) {
            return fail(
                MakeError(ProtocolErrorCode::LimitExceeded, "type too long", "type", id));
        }

        // payload
        auto payload_it = root.find("payload");
        if (payload_it == root.end() || !payload_it->is_object()) {
            return fail(
                MakeError(ProtocolErrorCode::InvalidRequest, "invalid field: payload", "payload", id));
        }

        // auth (optional)
        std::optional<Json> auth;
        auto auth_it = root.find("auth");
        if (auth_it != root.end()) {
            if (!auth_it->is_object()) {
                return fail(
                    MakeError(ProtocolErrorCode::InvalidRequest, "invalid field: auth", "auth", id));
            }
            auth = *auth_it;
        }

        if (!is_known_type(type)) {
            return fail(
                MakeError(ProtocolErrorCode::UnknownType, "unknown type", "type", id));
        }

        Request req;
        req.v = v;
        req.id = id;
        req.type = type;
        req.payload = *payload_it;
        req.auth = std::move(auth);
        return ProtocolResult<Request>::Success(std::move(req));
    } catch (const std::exception&) {
        return fail(MakeError(ProtocolErrorCode::InternalError, "internal error", "", ""));
    } catch (...) {
        return fail(MakeError(ProtocolErrorCode::InternalError, "internal error", "", ""));
    }
}

ProtocolResult<std::vector<std::byte>> ProtocolCodec::serialize_response(const Response& resp) const {
    try {
        Json j = Json::object();
        j["v"] = resp.v;
        j["id"] = resp.id;
        j["ok"] = resp.ok;
        j["code"] = std::string(ErrorCodeString(resp.code));
        j["msg"] = resp.msg;
        if (resp.ok) {
            j["data"] = resp.data.is_null() ? Json::object() : resp.data;
        } else {
            if (resp.error.has_value()) {
                j["error"] = *resp.error;
            } else {
                j["error"] = Json::object();
            }
        }
        // Do not include sensitive payload/auth by design; Response does not carry them.
        return ProtocolResult<std::vector<std::byte>>::Success(ToBytes(j.dump()));
    } catch (const std::exception&) {
        return ProtocolResult<std::vector<std::byte>>::Fail(
            MakeError(ProtocolErrorCode::InternalError, "internal error", "", resp.id));
    } catch (...) {
        return ProtocolResult<std::vector<std::byte>>::Fail(
            MakeError(ProtocolErrorCode::InternalError, "internal error", "", resp.id));
    }
}

Response ProtocolCodec::make_error(std::string_view id, ProtocolErrorCode code,
                                   std::string_view msg, std::string_view field) const {
    Response resp;
    resp.v = kProtocolVersion;
    resp.id = std::string(id);
    resp.ok = false;
    resp.code = code;
    resp.msg = msg.empty() ? std::string(ErrorCodeMessage(code)) : std::string(msg);
    resp.data = Json::object();
    Json err = Json::object();
    if (!field.empty()) {
        err["field"] = std::string(field);
    }
    resp.error = std::move(err);
    return resp;
}

Response ProtocolCodec::make_ok(std::string_view id, nlohmann::json data) const {
    Response resp;
    resp.v = kProtocolVersion;
    resp.id = std::string(id);
    resp.ok = true;
    resp.code = ProtocolErrorCode::Ok;
    resp.msg = std::string(ErrorCodeMessage(ProtocolErrorCode::Ok));
    resp.data = data.is_object() ? std::move(data) : Json::object();
    resp.error = std::nullopt;
    return resp;
}

std::vector<std::byte> ProtocolCodec::encode_error_response(std::string_view id,
                                                            ProtocolErrorCode code,
                                                            std::string_view msg,
                                                            std::string_view field) const {
    try {
        auto resp = make_error(id, code, msg, field);
        auto bytes = serialize_response(resp);
        if (bytes.ok() && bytes.value.has_value()) {
            return std::move(*bytes.value);
        }
    } catch (...) {
        // fall through
    }
    return MinimalInternalErrorBytes();
}

}  // namespace actuator::protocol
