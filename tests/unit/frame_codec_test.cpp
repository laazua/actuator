#include "protocol/frame_codec.hpp"

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using actuator::protocol::FrameCodecConfig;
using actuator::protocol::FrameDecoder;
using actuator::protocol::FrameEncoder;
using actuator::protocol::Status;
using actuator::protocol::StatusCode;
using actuator::protocol::kFrameHeaderSize;
using actuator::protocol::kHardMaxBodySize;

std::vector<std::byte> Bytes(std::string_view s) {
    std::vector<std::byte> out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
    }
    return out;
}

std::vector<std::byte> FrameFromBody(std::string_view body) {
    FrameEncoder enc;
    auto [st, frame] = enc.encode(std::span<const std::byte>(Bytes(body).data(), body.size()));
    assert(st.ok());
    return frame;
}

void test_encode_decode_empty_body() {
    FrameEncoder enc;
    auto [st, frame] = enc.encode(std::span<const std::byte>());
    assert(st.ok());
    assert(frame.size() == 4);
    assert(frame[0] == std::byte{0x00});
    assert(frame[1] == std::byte{0x00});
    assert(frame[2] == std::byte{0x00});
    assert(frame[3] == std::byte{0x00});

    FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    auto dst = dec.push(std::span<const std::byte>(frame.data(), frame.size()), frames);
    assert(dst.ok());
    assert(frames.size() == 1);
    assert(frames[0].empty());
}

void test_encode_decode_small_body() {
    const std::string payload = "hello-frame";
    auto body = Bytes(payload);
    FrameEncoder enc;
    std::vector<std::byte> wire;
    auto st = enc.encode(std::span<const std::byte>(body.data(), body.size()), wire);
    assert(st.ok());
    assert(wire.size() == kFrameHeaderSize + body.size());

    FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    auto dst = dec.push(std::span<const std::byte>(wire.data(), wire.size()), frames);
    assert(dst.ok());
    assert(frames.size() == 1);
    assert(frames[0] == body);
}

void test_encode_big_endian_length() {
    std::vector<std::byte> body(0x00010203u, std::byte{0x41});  // 66051 bytes, within hard limit
    FrameEncoder enc(FrameCodecConfig{0x00010203u});
    auto [st, frame] = enc.encode(std::span<const std::byte>(body.data(), body.size()));
    assert(st.ok());
    assert(frame.size() == 4u + body.size());
    assert(frame[0] == std::byte{0x00});
    assert(frame[1] == std::byte{0x01});
    assert(frame[2] == std::byte{0x02});
    assert(frame[3] == std::byte{0x03});
}

void test_decode_partial_header() {
    auto frame = FrameFromBody("abc");
    FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    for (size_t i = 0; i < 3; ++i) {
        auto st = dec.push(std::span<const std::byte>(&frame[i], 1), frames);
        assert(st.ok());
        assert(frames.empty());
    }
    auto st = dec.push(std::span<const std::byte>(frame.data() + 3, frame.size() - 3), frames);
    assert(st.ok());
    assert(frames.size() == 1);
    assert(frames[0] == Bytes("abc"));
}

void test_decode_partial_body() {
    auto frame = FrameFromBody("hello");
    FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    // send header + first 2 body bytes
    auto st1 = dec.push(std::span<const std::byte>(frame.data(), 6), frames);
    assert(st1.ok());
    assert(frames.empty());
    assert(dec.buffered_bytes() == 6);

    auto st2 = dec.push(std::span<const std::byte>(frame.data() + 6, frame.size() - 6), frames);
    assert(st2.ok());
    assert(frames.size() == 1);
    assert(frames[0] == Bytes("hello"));
    assert(dec.buffered_bytes() == 0);
}

void test_decode_multiple_frames_one_push() {
    auto f1 = FrameFromBody("first");
    auto f2 = FrameFromBody("second");
    auto f3 = FrameFromBody("");
    std::vector<std::byte> wire;
    wire.insert(wire.end(), f1.begin(), f1.end());
    wire.insert(wire.end(), f2.begin(), f2.end());
    wire.insert(wire.end(), f3.begin(), f3.end());

    FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    auto st = dec.push(std::span<const std::byte>(wire.data(), wire.size()), frames);
    assert(st.ok());
    assert(frames.size() == 3);
    assert(frames[0] == Bytes("first"));
    assert(frames[1] == Bytes("second"));
    assert(frames[2].empty());
}

void test_decode_frame_across_chunks() {
    auto frame = FrameFromBody("chunked-payload");
    FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    for (size_t i = 0; i < frame.size(); ++i) {
        auto st = dec.push(std::span<const std::byte>(&frame[i], 1), frames);
        assert(st.ok());
    }
    assert(frames.size() == 1);
    assert(frames[0] == Bytes("chunked-payload"));
}

void test_decode_mixed_partial_and_multi() {
    auto f1 = FrameFromBody("one");
    auto f2 = FrameFromBody("two");
    auto f3 = FrameFromBody("three");
    std::vector<std::byte> wire;
    wire.insert(wire.end(), f1.begin(), f1.end());
    wire.insert(wire.end(), f2.begin(), f2.end());
    wire.insert(wire.end(), f3.begin(), f3.end());

    FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    // send f1 + f2 + partial f3 header
    const size_t first_cut = f1.size() + f2.size() + 2;
    auto st1 = dec.push(std::span<const std::byte>(wire.data(), first_cut), frames);
    assert(st1.ok());
    assert(frames.size() == 2);
    assert(frames[0] == Bytes("one"));
    assert(frames[1] == Bytes("two"));

    auto st2 = dec.push(std::span<const std::byte>(wire.data() + first_cut, wire.size() - first_cut), frames);
    assert(st2.ok());
    assert(frames.size() == 3);
    assert(frames[2] == Bytes("three"));
}

void test_reject_body_over_max() {
    FrameCodecConfig cfg;
    cfg.max_body_size = 8;
    FrameDecoder dec(cfg);
    std::vector<std::vector<std::byte>> frames;
    // header declares length 9
    std::byte header[4] = {std::byte{0}, std::byte{0}, std::byte{0}, std::byte{9}};
    auto st = dec.push(std::span<const std::byte>(header, 4), frames);
    assert(!st.ok());
    assert(st.code() == StatusCode::LimitExceeded);
    assert(dec.failed());
    assert(frames.empty());
}

void test_reject_default_limit_boundary() {
    FrameCodecConfig cfg;
    cfg.max_body_size = 8;
    FrameEncoder enc(cfg);

    std::vector<std::byte> ok_body(8, std::byte{0x01});
    auto [st_ok, frame_ok] = enc.encode(std::span<const std::byte>(ok_body.data(), ok_body.size()));
    assert(st_ok.ok());
    FrameDecoder dec_ok(cfg);
    std::vector<std::vector<std::byte>> frames;
    auto dst = dec_ok.push(std::span<const std::byte>(frame_ok.data(), frame_ok.size()), frames);
    assert(dst.ok());
    assert(frames.size() == 1);
    assert(frames[0].size() == 8);

    std::vector<std::byte> bad_body(9, std::byte{0x01});
    auto [st_bad, frame_bad] = enc.encode(std::span<const std::byte>(bad_body.data(), bad_body.size()));
    assert(!st_bad.ok());
    assert(st_bad.code() == StatusCode::LimitExceeded);
    assert(frame_bad.empty());
}

void test_reject_invalid_config_zero() {
    FrameCodecConfig cfg{0};
    FrameEncoder enc(cfg);
    assert(!enc.status().ok());
    assert(enc.status().code() == StatusCode::InvalidArgument);
    auto [st, frame] = enc.encode(std::span<const std::byte>());
    assert(!st.ok());
    assert(st.code() == StatusCode::InvalidArgument);
    assert(frame.empty());

    FrameDecoder dec(cfg);
    assert(dec.failed());
    assert(!dec.status().ok());
    std::vector<std::vector<std::byte>> frames;
    auto dst = dec.push(std::span<const std::byte>(), frames);
    assert(!dst.ok());
}

void test_reject_invalid_config_over_hard_max() {
    FrameCodecConfig cfg{kHardMaxBodySize + 1};
    FrameEncoder enc(cfg);
    assert(!enc.status().ok());
    assert(enc.status().code() == StatusCode::InvalidArgument);

    FrameDecoder dec(cfg);
    assert(dec.failed());
    std::vector<std::vector<std::byte>> frames;
    auto body = Bytes("x");
    auto [st, frame] = enc.encode(std::span<const std::byte>(body.data(), body.size()));
    (void)frame;
    assert(!st.ok());
    auto dst = dec.push(std::span<const std::byte>(body.data(), body.size()), frames);
    assert(!dst.ok());
    assert(dst.code() == StatusCode::InvalidArgument);
}

void test_encode_reject_oversized_body() {
    FrameCodecConfig cfg{4};
    FrameEncoder enc(cfg);
    std::vector<std::byte> body(5, std::byte{0x01});
    std::vector<std::byte> out;
    auto st = enc.encode(std::span<const std::byte>(body.data(), body.size()), out);
    assert(!st.ok());
    assert(st.code() == StatusCode::LimitExceeded);
    assert(out.empty());
}

void test_decode_overflow_length() {
    // length = UINT32_MAX, exceeds any reasonable max_body_size and should be rejected as LimitExceeded
    FrameCodecConfig cfg{1024};
    FrameDecoder dec(cfg);
    std::vector<std::vector<std::byte>> frames;
    std::byte header[4] = {std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF}};
    auto st = dec.push(std::span<const std::byte>(header, 4), frames);
    assert(!st.ok());
    assert(st.code() == StatusCode::LimitExceeded);
    assert(dec.failed());
}

void test_decoder_failed_then_push() {
    FrameCodecConfig cfg{4};
    FrameDecoder dec(cfg);
    std::vector<std::vector<std::byte>> frames;
    std::byte bad_header[4] = {std::byte{0}, std::byte{0}, std::byte{0}, std::byte{5}};
    auto st = dec.push(std::span<const std::byte>(bad_header, 4), frames);
    assert(!st.ok());
    assert(dec.failed());

    auto good = FrameFromBody("ok");
    std::vector<std::vector<std::byte>> frames2;
    auto st2 = dec.push(std::span<const std::byte>(good.data(), good.size()), frames2);
    assert(!st2.ok());
    assert(st2.code() == st.code());
    assert(frames2.empty());
}

void test_decoder_reset_recovers() {
    FrameCodecConfig cfg{4};
    FrameDecoder dec(cfg);
    std::vector<std::vector<std::byte>> frames;
    std::byte bad_header[4] = {std::byte{0}, std::byte{0}, std::byte{0}, std::byte{5}};
    assert(!dec.push(std::span<const std::byte>(bad_header, 4), frames).ok());
    assert(dec.failed());

    dec.reset();
    assert(!dec.failed());
    assert(dec.status().ok());
    assert(dec.buffered_bytes() == 0);

    auto good = FrameFromBody("ok");
    std::vector<std::vector<std::byte>> frames2;
    auto st = dec.push(std::span<const std::byte>(good.data(), good.size()), frames2);
    assert(st.ok());
    assert(frames2.size() == 1);
    assert(frames2[0] == Bytes("ok"));
}

void test_buffered_bytes_bounded() {
    FrameCodecConfig cfg{16};
    FrameDecoder dec(cfg);
    std::vector<std::vector<std::byte>> frames;
    // push many partial frames: header + partial body, never completing beyond bound
    auto frame = FrameFromBody("0123456789abcdef"); // 16 bytes
    for (int i = 0; i < 200; ++i) {
        // feed a frame then consume it by feeding complete; also feed partials
        auto st = dec.push(std::span<const std::byte>(frame.data(), frame.size()), frames);
        assert(st.ok());
    }
    assert(frames.size() == 200);
    assert(dec.buffered_bytes() == 0);

    // partial tail should remain bounded
    auto st2 = dec.push(std::span<const std::byte>(frame.data(), 10), frames); // partial
    assert(st2.ok());
    assert(dec.buffered_bytes() == 10);
    assert(dec.buffered_bytes() < kFrameHeaderSize + cfg.max_body_size);
}

void test_no_payload_in_error_message() {
    const std::string sentinel = "SUPER_SECRET_PAYLOAD";
    auto body = Bytes(sentinel);
    FrameCodecConfig cfg{4};
    FrameEncoder enc(cfg);
    auto [st, frame] = enc.encode(std::span<const std::byte>(body.data(), body.size()));
    assert(!st.ok());
    assert(st.message().find(sentinel) == std::string::npos);
    (void)frame;
}

void test_push_empty_input_normal_and_failed() {
    FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    auto st = dec.push(std::span<const std::byte>(), frames);
    assert(st.ok());
    assert(frames.empty());
    assert(!dec.failed());

    FrameCodecConfig bad{0};
    FrameDecoder failed_dec(bad);
    assert(failed_dec.failed());
    std::vector<std::vector<std::byte>> frames2;
    auto st2 = failed_dec.push(std::span<const std::byte>(), frames2);
    assert(!st2.ok());
    assert(st2.code() == StatusCode::InvalidArgument);
    assert(frames2.empty());
}

void test_invalid_config_runtime_behavior() {
    FrameCodecConfig cfg{0};
    FrameEncoder enc(cfg);
    auto [st, out] = enc.encode(std::span<const std::byte>());
    assert(!st.ok());
    assert(st.code() == StatusCode::InvalidArgument);
    assert(out.empty());

    FrameDecoder dec(cfg);
    std::vector<std::vector<std::byte>> frames;
    auto body = Bytes("abc");
    auto dst = dec.push(std::span<const std::byte>(body.data(), body.size()), frames);
    assert(!dst.ok());
    assert(dst.code() == StatusCode::InvalidArgument);
    assert(frames.empty());

    dec.reset(); // reset keeps config; invalid config stays failed
    assert(dec.failed());
    auto dst2 = dec.push(std::span<const std::byte>(body.data(), body.size()), frames);
    assert(!dst2.ok());
}

}  // namespace

int main() {
    test_encode_decode_empty_body();
    test_encode_decode_small_body();
    test_encode_big_endian_length();
    test_decode_partial_header();
    test_decode_partial_body();
    test_decode_multiple_frames_one_push();
    test_decode_frame_across_chunks();
    test_decode_mixed_partial_and_multi();
    test_reject_body_over_max();
    test_reject_default_limit_boundary();
    test_reject_invalid_config_zero();
    test_reject_invalid_config_over_hard_max();
    test_encode_reject_oversized_body();
    test_decode_overflow_length();
    test_decoder_failed_then_push();
    test_decoder_reset_recovers();
    test_buffered_bytes_bounded();
    test_no_payload_in_error_message();
    test_push_empty_input_normal_and_failed();
    test_invalid_config_runtime_behavior();
    return 0;
}
