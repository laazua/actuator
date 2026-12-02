#include "protocol/frame_codec.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <utility>

namespace actuator::protocol {

namespace {

[[nodiscard]] bool AddWouldOverflow(size_t a, size_t b) {
    return b > (std::numeric_limits<size_t>::max() - a);
}

[[nodiscard]] const char* FrameStatusCodeString(StatusCode code) noexcept {
    switch (code) {
        case StatusCode::Ok:
            return "OK";
        case StatusCode::InvalidArgument:
            return "INVALID_ARGUMENT";
        case StatusCode::LimitExceeded:
            return "LIMIT_EXCEEDED";
        case StatusCode::InvalidFrame:
            return "INVALID_FRAME";
    }
    return "INVALID_FRAME";
}

}  // namespace

FrameEncoder::FrameEncoder(FrameCodecConfig config) : config_(config), status_(ValidateFrameCodecConfig(config)) {}

Status FrameEncoder::status() const noexcept {
    return status_;
}

const FrameCodecConfig& FrameEncoder::config() const noexcept {
    return config_;
}

Status FrameEncoder::encode(std::span<const std::byte> body, std::vector<std::byte>& out) const {
    if (!status_.ok()) {
        return status_;
    }
    if (body.size() > config_.max_body_size) {
        return Status::LimitExceeded("body length exceeds max_body_size");
    }
    if (body.size() > static_cast<size_t>(std::numeric_limits<uint32_t>::max())) {
        return Status::InvalidFrame("body length exceeds uint32_t");
    }
    if (AddWouldOverflow(kFrameHeaderSize, body.size())) {
        return Status::InvalidFrame("frame size overflow");
    }

    const auto body_len = static_cast<uint32_t>(body.size());
    const size_t old_size = out.size();
    if (AddWouldOverflow(old_size, kFrameHeaderSize + body.size())) {
        return Status::InvalidFrame("output size overflow");
    }
    out.resize(old_size + kFrameHeaderSize + body.size());
    std::byte header[kFrameHeaderSize]{};
    EncodeU32Be(body_len, header);
    std::copy(header, header + kFrameHeaderSize, out.begin() + static_cast<std::ptrdiff_t>(old_size));
    if (!body.empty()) {
        std::copy(body.begin(), body.end(),
                  out.begin() + static_cast<std::ptrdiff_t>(old_size + kFrameHeaderSize));
    }
    return Status::Ok();
}

std::pair<Status, std::vector<std::byte>> FrameEncoder::encode(std::span<const std::byte> body) const {
    std::vector<std::byte> out;
    auto st = encode(body, out);
    if (!st.ok()) {
        out.clear();
    }
    return {std::move(st), std::move(out)};
}

FrameDecoder::FrameDecoder(FrameCodecConfig config) : config_(config), status_(ValidateFrameCodecConfig(config)) {
    if (!status_.ok()) {
        failed_ = true;
    }
}

void FrameDecoder::set_audit_logger(actuator::log::Logger* logger, uint64_t conn_id) noexcept {
    audit_logger_ = logger;
    audit_conn_id_ = conn_id;
}

Status FrameDecoder::status() const noexcept {
    return status_;
}

bool FrameDecoder::failed() const noexcept {
    return failed_;
}

const FrameCodecConfig& FrameDecoder::config() const noexcept {
    return config_;
}

size_t FrameDecoder::buffered_bytes() const noexcept {
    return buffer_.size() - offset_;
}

void FrameDecoder::audit_error(const Status& error) const {
    if (audit_logger_ == nullptr) {
        return;
    }
    std::string msg = "event=protocol_error result=error conn_id=" + std::to_string(audit_conn_id_) +
                      " request_id=<unknown> code=" + FrameStatusCodeString(error.code()) +
                      " stage=frame_decode reason=" + error.message();
    audit_logger_->log(actuator::log::LogLevel::Warn, msg);
}

Status FrameDecoder::fail(Status error) {
    failed_ = true;
    audit_error(error);
    status_ = std::move(error);
    buffer_.clear();
    offset_ = 0;
    return status_;
}

void FrameDecoder::compact_if_needed() {
    if (offset_ == 0) {
        return;
    }
    if (offset_ == buffer_.size()) {
        buffer_.clear();
        offset_ = 0;
        return;
    }
    if (offset_ >= 4096 || offset_ >= buffer_.size() / 2) {
        buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(offset_));
        offset_ = 0;
    }
}

Status FrameDecoder::push(std::span<const std::byte> data, std::vector<std::vector<std::byte>>& out_frames) {
    if (failed_) {
        return status_;
    }
    if (data.empty()) {
        return Status::Ok();
    }

    const size_t readable = buffer_.size() - offset_;
    if (AddWouldOverflow(readable, data.size()) ||
        AddWouldOverflow(buffer_.size(), data.size())) {
        return fail(Status::InvalidFrame("input size overflow"));
    }

    buffer_.insert(buffer_.end(), data.begin(), data.end());

    while (true) {
        const size_t cur_readable = buffer_.size() - offset_;
        if (cur_readable < kFrameHeaderSize) {
            break;
        }

        std::byte header[kFrameHeaderSize]{};
        std::copy_n(buffer_.begin() + static_cast<std::ptrdiff_t>(offset_), kFrameHeaderSize, header);
        const uint32_t body_len = DecodeU32Be(std::span<const std::byte, kFrameHeaderSize>(header, kFrameHeaderSize));

        if (body_len > config_.max_body_size) {
            return fail(Status::LimitExceeded("body length exceeds max_body_size"));
        }
        if (AddWouldOverflow(kFrameHeaderSize, static_cast<size_t>(body_len))) {
            return fail(Status::InvalidFrame("frame size overflow"));
        }

        const size_t frame_size = kFrameHeaderSize + static_cast<size_t>(body_len);
        if (cur_readable < frame_size) {
            break;  // incomplete body
        }

        std::vector<std::byte> body;
        body.resize(static_cast<size_t>(body_len));
        if (body_len > 0) {
            std::copy_n(buffer_.begin() + static_cast<std::ptrdiff_t>(offset_ + kFrameHeaderSize), body_len,
                        body.begin());
        }
        out_frames.push_back(std::move(body));
        offset_ += frame_size;
    }

    compact_if_needed();

    const size_t residual = buffer_.size() - offset_;
    const size_t max_residual = kFrameHeaderSize + static_cast<size_t>(config_.max_body_size);
    if (!failed_ && residual >= max_residual) {
        return fail(Status::InvalidFrame("decoder buffer invariant violated"));
    }

    return Status::Ok();
}

void FrameDecoder::reset() {
    buffer_.clear();
    offset_ = 0;
    failed_ = false;
    status_ = ValidateFrameCodecConfig(config_);
    if (!status_.ok()) {
        failed_ = true;
    }
}

}  // namespace actuator::protocol
