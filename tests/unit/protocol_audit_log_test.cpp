#include "protocol/frame_codec.hpp"
#include "protocol/protocol_codec.hpp"

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

class CaptureLogger : public actuator::log::Logger {
public:
    void log(actuator::log::LogLevel level, std::string_view message) override {
        std::lock_guard<std::mutex> lock(mu_);
        entries_.emplace_back(level, std::string(message));
    }

    [[nodiscard]] bool contains(std::string_view needle) const {
        std::lock_guard<std::mutex> lock(mu_);
        for (const auto& [_, msg] : entries_) {
            if (msg.find(needle) != std::string::npos) {
                return true;
            }
        }
        return false;
    }

    [[nodiscard]] bool contains_all(const std::vector<std::string_view>& needles) const {
        std::lock_guard<std::mutex> lock(mu_);
        for (const auto& [_, msg] : entries_) {
            bool all = true;
            for (auto n : needles) {
                if (msg.find(n) == std::string::npos) {
                    all = false;
                    break;
                }
            }
            if (all) return true;
        }
        return false;
    }

private:
    mutable std::mutex mu_;
    std::vector<std::pair<actuator::log::LogLevel, std::string>> entries_;
};

std::vector<std::byte> bytes_from_string(std::string_view s) {
    std::vector<std::byte> out(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        out[i] = static_cast<std::byte>(static_cast<unsigned char>(s[i]));
    }
    return out;
}

void test_frame_decoder_logs_protocol_error() {
    CaptureLogger logger;
    actuator::protocol::FrameCodecConfig cfg;
    cfg.max_body_size = 8;
    actuator::protocol::FrameDecoder dec(cfg);
    dec.set_audit_logger(&logger, 42);

    // body length 9 > 8
    std::vector<std::byte> wire = {std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x09},
                                   std::byte{'A'},  std::byte{'B'},  std::byte{'C'}};
    std::vector<std::vector<std::byte>> out;
    auto st = dec.push(wire, out);
    assert(!st.ok());
    assert(logger.contains_all({"event=protocol_error", "result=error", "conn_id=42", "request_id=<unknown>",
                                "stage=frame_decode"}));
    assert(logger.contains("code="));
}

void test_protocol_codec_logs_parse_error() {
    CaptureLogger logger;
    actuator::protocol::ProtocolCodec codec;
    codec.set_audit_logger(&logger);

    auto bad_json = bytes_from_string("{bad json");
    auto r1 = codec.parse_request(std::span<const std::byte>(bad_json.data(), bad_json.size()), 7);
    assert(!r1.ok());
    assert(logger.contains_all({"event=protocol_error", "result=error", "conn_id=7", "request_id=<unknown>",
                                "code=INVALID_JSON", "stage=protocol_parse"}));

    // safe request_id extraction
    CaptureLogger logger2;
    codec.set_audit_logger(&logger2);
    auto bad_req = bytes_from_string(R"({"v":1,"id":"r1","type":"no.such.type","payload":{}})");
    auto r2 = codec.parse_request(std::span<const std::byte>(bad_req.data(), bad_req.size()), 8);
    assert(!r2.ok());
    assert(logger2.contains_all({"event=protocol_error", "result=error", "conn_id=8", "request_id=r1",
                                 "code=UNKNOWN_TYPE", "stage=protocol_parse"}));

    // unsafe id must not be echoed
    CaptureLogger logger3;
    codec.set_audit_logger(&logger3);
    std::string bad_id_req = std::string("{\"v\":1,\"id\":\"bad\nid\",\"type\":\"ping\",\"payload\":{}}");
    auto bad_id_bytes = bytes_from_string(bad_id_req);
    auto r3 = codec.parse_request(std::span<const std::byte>(bad_id_bytes.data(), bad_id_bytes.size()), 9);
    assert(!r3.ok());
    assert(logger3.contains_all({"event=protocol_error", "result=error", "conn_id=9", "request_id=<unknown>",
                                 "stage=protocol_parse"}));
    assert(!logger3.contains("bad\nid"));
}

}  // namespace

int main() {
    test_frame_decoder_logs_protocol_error();
    test_protocol_codec_logs_parse_error();
    return 0;
}
