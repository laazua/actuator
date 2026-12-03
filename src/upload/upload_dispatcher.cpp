#include "upload/upload_dispatcher.hpp"

#include "upload/base64.hpp"
#include "common/sha256.hpp"
#include "upload/upload_path.hpp"

#include "protocol/frame_codec.hpp"

#include <nlohmann/json.hpp>

#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace actuator::upload {
namespace {

using Json = nlohmann::json;
using actuator::protocol::ProtocolErrorCode;
using actuator::protocol::Response;

void Log(actuator::log::Logger* logger, actuator::log::LogLevel level, const std::string& msg) {
    if (logger != nullptr) logger->log(level, msg);
}

[[nodiscard]] std::string SafeId(const std::string& id) { return id.empty() ? "<empty>" : id; }

[[nodiscard]] Response MakeErr(std::string_view id, ProtocolErrorCode code, std::string_view field = {},
                                std::string_view reason = {}) {
    Response r;
    r.v = actuator::protocol::kProtocolVersion;
    r.id = std::string(id);
    r.ok = false;
    r.code = code;
    r.msg = std::string(actuator::protocol::ErrorCodeMessage(code));
    r.data = Json::object();
    Json err = Json::object();
    if (!field.empty()) err["field"] = std::string(field);
    if (!reason.empty()) err["reason"] = std::string(reason);
    r.error = std::move(err);
    return r;
}

[[nodiscard]] Response MakeOkResp(const std::string& req_id, const std::string& upload_id, uint64_t offset,
                                  uint64_t received_bytes, uint64_t total_size, bool eof, bool committed) {
    Response r;
    r.v = actuator::protocol::kProtocolVersion;
    r.id = req_id;
    r.ok = true;
    r.code = ProtocolErrorCode::Ok;
    r.msg = std::string(actuator::protocol::ErrorCodeMessage(ProtocolErrorCode::Ok));
    r.data = Json::object();
    r.data["upload_id"] = upload_id;
    r.data["offset"] = offset;
    r.data["received_bytes"] = received_bytes;
    r.data["total_size"] = total_size;
    r.data["eof"] = eof;
    r.data["committed"] = committed;
    r.error = std::nullopt;
    return r;
}



[[nodiscard]] bool IsValidUploadIdFormat(std::string_view id, size_t max_bytes) {
    if (id.empty() || id.size() > max_bytes) return false;
    for (unsigned char c : id) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                        c == '.' || c == '_' || c == ':' || c == '-';
        if (!ok) return false;
    }
    return true;
}

[[nodiscard]] std::string MakeTmpBasename(uint64_t conn_id, const std::string& upload_id, uint64_t seq) {
    // server-generated, no raw upload_id/path in name; use hash fragment
    const auto h = actuator::common::Sha256Hex(upload_id + ":" + std::to_string(conn_id) + ":" + std::to_string(seq));
    return ".actupload_" + h.substr(0, 16) + "_" + std::to_string(seq) + ".tmp";
}

}  // namespace

UploadDispatcher::UploadDispatcher(actuator::net::TcpServer& server,
                                   UploadExecutor& executor,
                                   const actuator::protocol::ProtocolCodec& codec,
                                   UploadConfig cfg,
                                   std::string upload_root_real,
                                   actuator::log::Logger* logger)
    : server_(server), executor_(executor), codec_(codec), cfg_(std::move(cfg)),
      upload_root_real_(std::move(upload_root_real)), logger_(logger) {}

void UploadDispatcher::AbortConnectionUploads(ConnectionUploadState& state, uint64_t conn_id) {
    // Poll-thread only. B6: if in_flight, set aborted, clear in_flight, submit AbortCleanup, no wait.
    std::vector<std::shared_ptr<UploadSession>> to_abort;
    for (auto& [id, sess] : state.sessions) {
        if (sess && sess->state == UploadSessionState::Receiving) {
            to_abort.push_back(sess);
        }
    }
    for (auto& sess : to_abort) {
        if (!sess) continue;
        sess->aborted = true;
        if (sess->cleanup_pending) continue;
        if (sess->in_flight) {
            sess->in_flight = false;
            sess->cleanup_pending = true;
            UploadIoTask task;
            task.op = UploadIoOp::AbortCleanup;
            task.upload_root_real = upload_root_real_;
            task.parent_dir_realpath = sess->parent_dir_realpath;
            task.tmp_basename = sess->tmp_basename;
            task.final_basename = sess->final_basename;
            task.conn_id = conn_id;
            task.upload_id = sess->upload_id;
            task.path_hash = sess->path_hash_hex;
            const bool submitted = executor_.submit(std::move(task), [logger = logger_, conn_id, upload_id = sess->upload_id](UploadIoResult) {
                Log(logger, actuator::log::LogLevel::Info,
                    "event=file_upload_abort conn_id=" + std::to_string(conn_id) +
                        " upload_id=" + SafeId(upload_id) + " reason=disconnect cleaned=true");
            });
            if (!submitted) {
                // best-effort fallback in close/shutdown path only
                std::string p = sess->parent_dir_realpath + "/" + sess->tmp_basename;
                ::unlink(p.c_str());
                Log(logger_, actuator::log::LogLevel::Warn,
                    "event=file_upload_abort conn_id=" + std::to_string(conn_id) +
                        " upload_id=" + SafeId(sess->upload_id) + " reason=cleanup_fallback stage=unlinkat");
            }
        } else {
            sess->cleanup_pending = true;
            UploadIoTask task;
            task.op = UploadIoOp::AbortCleanup;
            task.upload_root_real = upload_root_real_;
            task.parent_dir_realpath = sess->parent_dir_realpath;
            task.tmp_basename = sess->tmp_basename;
            task.final_basename = sess->final_basename;
            task.conn_id = conn_id;
            task.upload_id = sess->upload_id;
            task.path_hash = sess->path_hash_hex;
            // sync-ish cleanup via executor? Prefer executor; but for no in-flight can be quick.
            const bool submitted = executor_.submit(std::move(task), [logger = logger_, conn_id, upload_id = sess->upload_id](UploadIoResult) {
                Log(logger, actuator::log::LogLevel::Info,
                    "event=file_upload_abort conn_id=" + std::to_string(conn_id) +
                        " upload_id=" + SafeId(upload_id) + " reason=disconnect cleaned=true");
            });
            if (!submitted) {
                std::string p = sess->parent_dir_realpath + "/" + sess->tmp_basename;
                ::unlink(p.c_str());
                Log(logger_, actuator::log::LogLevel::Warn,
                    "event=file_upload_abort conn_id=" + std::to_string(conn_id) +
                        " upload_id=" + SafeId(sess->upload_id) + " reason=cleanup_fallback stage=unlinkat");
            }
        }
    }
    // remove receiving sessions; keep committed? on_close will reset context anyway
    for (auto& sess : to_abort) {
        if (sess) state.RemoveSession(sess->upload_id);
    }
}

UploadDispatchResult UploadDispatcher::Dispatch(const actuator::protocol::Request& req,
                                                uint64_t conn_id,
                                                int conn_fd,
                                                std::shared_ptr<ConnectionUploadState> state) {
    UploadDispatchResult out;
    if (req.type != "file.upload") return out;
    const std::string req_id = req.id;

    auto reject = [&](ProtocolErrorCode code, std::string_view field = {}, std::string_view reason = {},
                      actuator::log::LogLevel level = actuator::log::LogLevel::Warn) {
        Log(logger_, level,
            "event=file_upload_reject conn_id=" + std::to_string(conn_id) + " request_id=" + SafeId(req_id) +
                " code=" + std::string(actuator::protocol::ErrorCodeString(code)) +
                (field.empty() ? "" : " field=" + std::string(field)) +
                (reason.empty() ? "" : " reason=" + std::string(reason)));
        out.has_immediate = true;
        out.immediate_response = MakeErr(req_id, code, field, reason);
        return out;
    };

    if (!state) {
        out.has_immediate = true;
        out.immediate_response = MakeErr(req_id, ProtocolErrorCode::InternalError, "", "state_missing");
        return out;
    }

    const auto& payload = req.payload;
    if (!payload.is_object()) {
        return reject(ProtocolErrorCode::InvalidRequest, "payload");
    }

    // unknown fields rejected
    for (auto it = payload.begin(); it != payload.end(); ++it) {
        const std::string& k = it.key();
        if (k != "upload_id" && k != "path" && k != "offset" && k != "total_size" && k != "data_b64" && k != "eof") {
            return reject(ProtocolErrorCode::InvalidRequest, "payload." + k);
        }
    }

    // required fields
    const auto uid_it = payload.find("upload_id");
    const auto path_it = payload.find("path");
    const auto off_it = payload.find("offset");
    const auto ts_it = payload.find("total_size");
    const auto data_it = payload.find("data_b64");
    const auto eof_it = payload.find("eof");
    if (uid_it == payload.end()) return reject(ProtocolErrorCode::InvalidRequest, "payload.upload_id");
    if (path_it == payload.end()) return reject(ProtocolErrorCode::InvalidRequest, "payload.path");
    if (off_it == payload.end()) return reject(ProtocolErrorCode::InvalidRequest, "payload.offset");
    if (ts_it == payload.end()) return reject(ProtocolErrorCode::InvalidRequest, "payload.total_size");
    if (data_it == payload.end()) return reject(ProtocolErrorCode::InvalidRequest, "payload.data_b64");
    if (eof_it == payload.end()) return reject(ProtocolErrorCode::InvalidRequest, "payload.eof");

    if (!uid_it->is_string()) return reject(ProtocolErrorCode::InvalidRequest, "payload.upload_id");
    if (!path_it->is_string()) return reject(ProtocolErrorCode::InvalidRequest, "payload.path");
    if (!off_it->is_number_integer() || off_it->is_boolean()) return reject(ProtocolErrorCode::InvalidRequest, "payload.offset");
    if (!ts_it->is_number_integer() || ts_it->is_boolean()) return reject(ProtocolErrorCode::InvalidRequest, "payload.total_size");
    if (!data_it->is_string()) return reject(ProtocolErrorCode::InvalidRequest, "payload.data_b64");
    if (!eof_it->is_boolean()) return reject(ProtocolErrorCode::InvalidRequest, "payload.eof");

    const std::string upload_id = uid_it->get<std::string>();
    const std::string raw_path = path_it->get<std::string>();
    const bool eof = eof_it->get<bool>();

    if (!IsValidUploadIdFormat(upload_id, cfg_.max_upload_id_bytes)) {
        return reject(ProtocolErrorCode::InvalidRequest, "payload.upload_id");
    }

    int64_t off_i = 0;
    int64_t ts_i = 0;
    try {
        off_i = off_it->get<int64_t>();
        ts_i = ts_it->get<int64_t>();
    } catch (...) {
        return reject(ProtocolErrorCode::InvalidRequest, "payload.offset");
    }
    if (off_i < 0) return reject(ProtocolErrorCode::InvalidRequest, "payload.offset");
    if (ts_i < 0) return reject(ProtocolErrorCode::InvalidRequest, "payload.total_size");
    const uint64_t offset = static_cast<uint64_t>(off_i);
    const uint64_t total_size = static_cast<uint64_t>(ts_i);
    if (total_size > cfg_.max_file_size) {
        return reject(ProtocolErrorCode::LimitExceeded, "payload.total_size");
    }
    if (offset > total_size) {
        return reject(ProtocolErrorCode::InvalidRequest, "payload.offset");
    }

    const std::string data_b64 = data_it->get<std::string>();
    auto decoded = Base64Decode(data_b64);
    if (!decoded.has_value()) {
        return reject(ProtocolErrorCode::InvalidRequest, "payload.data_b64");
    }
    if (decoded->size() > cfg_.max_chunk_bytes) {
        return reject(ProtocolErrorCode::LimitExceeded, "payload.data_b64");
    }
    const uint64_t chunk_len = static_cast<uint64_t>(decoded->size());
    if (offset + chunk_len > total_size) {
        return reject(ProtocolErrorCode::LimitExceeded, "payload.offset");
    }
    if (eof) {
        if (offset + chunk_len != total_size) {
            return reject(ProtocolErrorCode::InvalidRequest, "payload.eof");
        }
    } else {
        if (offset + chunk_len >= total_size) {
            return reject(ProtocolErrorCode::InvalidRequest, "payload.eof");
        }
    }

    // path validation (filesystem checks; poll thread, metadata only)
    auto pv = ValidateAndResolveUploadPath(raw_path, upload_root_real_, cfg_.max_path_bytes);
    if (!pv.ok) {
        if (pv.code == "NOT_FOUND") {
            return reject(ProtocolErrorCode::NotFound, "payload.path", "path_not_found");
        }
        if (pv.code == "INTERNAL_ERROR") {
            return reject(ProtocolErrorCode::InternalError, "payload.path", "path_check_failed",
                          actuator::log::LogLevel::Error);
        }
        return reject(ProtocolErrorCode::InvalidRequest, "payload.path", "path_rejected");
    }

    const actuator::common::Sha256Digest chunk_digest = actuator::common::Sha256(*decoded);

    // session lookup/create
    UploadSession* sess = state->Find(upload_id);
    if (sess == nullptr) {
        // can be new session only when offset==0 and not exceeding active limit
        if (offset != 0) {
            // unknown upload_id with non-zero offset - cannot prove; treat as conflict/expired
            return reject(ProtocolErrorCode::Conflict, "payload.upload_id", "upload_session_expired");
        }
        // check committed LRU? if it was evicted, we don't have record. New offset==0 means fresh upload - allowed with new session.
        if (state->active_receiving >= cfg_.max_active_uploads_per_conn) {
            return reject(ProtocolErrorCode::LimitExceeded, "payload.upload_id", "active_uploads_limit");
        }
        auto ns = std::make_shared<UploadSession>();
        ns->upload_id = upload_id;
        ns->relative_canonical = pv.relative_canonical;
        ns->path_hash_hex = pv.path_hash_hex;
        ns->parent_dir_realpath = pv.parent_dir_realpath;
        ns->final_basename = pv.final_basename;
        ns->total_size = total_size;
        ns->received_bytes = 0;
        ns->state = UploadSessionState::Receiving;
        ns->tmp_basename = MakeTmpBasename(conn_id, upload_id, 0);
        state->sessions[upload_id] = ns;
        state->active_receiving++;
        sess = ns.get();
        Log(logger_, actuator::log::LogLevel::Info,
            "event=file_upload_start conn_id=" + std::to_string(conn_id) + " request_id=" + SafeId(req_id) +
                " upload_id=" + upload_id + " path_hash=" + pv.path_hash_hex +
                " received_bytes=0 total_size=" + std::to_string(total_size) + " eof=" + (eof ? "true" : "false"));
    }

    // metadata conflict
    if (sess->relative_canonical != pv.relative_canonical || sess->total_size != total_size) {
        return reject(ProtocolErrorCode::Conflict, "payload.upload_id", "metadata_conflict");
    }

    // committed session handling
    if (sess->state == UploadSessionState::Committed) {
        if (total_size != sess->total_size || pv.relative_canonical != sess->relative_canonical) {
            return reject(ProtocolErrorCode::Conflict, "payload.upload_id", "metadata_conflict");
        }
        // consistent terminal probe: offset==total_size, empty chunk, eof
        if (offset == total_size && chunk_len == 0 && eof) {
            Log(logger_, actuator::log::LogLevel::Info,
                "event=file_upload_retry conn_id=" + std::to_string(conn_id) + " request_id=" + SafeId(req_id) +
                    " upload_id=" + upload_id + " offset=" + std::to_string(offset) +
                    " chunk_size=0 committed=true result=ok");
            out.has_immediate = true;
            out.immediate_response = MakeOkResp(req_id, upload_id, offset, sess->received_bytes, sess->total_size, eof, true);
            return out;
        }
        // any received chunk with same offset+size+digest is idempotent (row 357)
        for (const auto& c : sess->chunks) {
            if (c.offset == offset && c.size == static_cast<uint32_t>(chunk_len)) {
                if (c.sha256 == chunk_digest) {
                    Log(logger_, actuator::log::LogLevel::Info,
                        "event=file_upload_retry conn_id=" + std::to_string(conn_id) + " request_id=" + SafeId(req_id) +
                            " upload_id=" + upload_id + " offset=" + std::to_string(offset) +
                            " chunk_size=" + std::to_string(chunk_len) + " committed=true result=ok");
                    out.has_immediate = true;
                    out.immediate_response = MakeOkResp(req_id, upload_id, offset, sess->received_bytes, sess->total_size, eof, true);
                    return out;
                }
                return reject(ProtocolErrorCode::Conflict, "payload.data_b64", "data_conflict");
            }
            if (c.offset == offset && c.size != static_cast<uint32_t>(chunk_len)) {
                return reject(ProtocolErrorCode::Conflict, "payload.offset", "chunk_size_conflict");
            }
        }
        return reject(ProtocolErrorCode::Conflict, "payload.upload_id", "committed_conflict");
    }

    if (sess->state == UploadSessionState::Failed) {
        return reject(ProtocolErrorCode::Conflict, "payload.upload_id", "session_failed");
    }

    // in_flight
    if (sess->in_flight) {
        Log(logger_, actuator::log::LogLevel::Warn,
            "event=file_upload_reject conn_id=" + std::to_string(conn_id) + " request_id=" + SafeId(req_id) +
                " upload_id=" + upload_id + " code=BUSY reason=in_flight");
        out.has_immediate = true;
        out.immediate_response = MakeErr(req_id, ProtocolErrorCode::Busy, "payload.upload_id", "in_flight");
        return out;
    }

    // idempotency / conflict for receiving
    // check if offset matches any already received chunk
    bool is_retry = false;
    for (const auto& c : sess->chunks) {
        if (c.offset == offset && c.size == static_cast<uint32_t>(chunk_len)) {
            if (c.sha256 == chunk_digest) {
                is_retry = true;
                break;
            }
            return reject(ProtocolErrorCode::Conflict, "payload.data_b64", "data_conflict");
        }
        if (c.offset == offset && c.size != static_cast<uint32_t>(chunk_len)) {
            return reject(ProtocolErrorCode::Conflict, "payload.offset", "chunk_size_conflict");
        }
    }

    if (!is_retry) {
        if (offset != sess->received_bytes) {
            return reject(ProtocolErrorCode::Conflict, "payload.offset", "offset_mismatch");
        }
    } else {
        // idempotent retry - no disk IO
        Log(logger_, actuator::log::LogLevel::Info,
            "event=file_upload_retry conn_id=" + std::to_string(conn_id) + " request_id=" + SafeId(req_id) +
                " upload_id=" + upload_id + " offset=" + std::to_string(offset) +
                " chunk_size=" + std::to_string(chunk_len) +
                " committed=" + (sess->committed ? "true" : "false") + " result=ok");
        out.has_immediate = true;
        out.immediate_response = MakeOkResp(req_id, upload_id, offset, sess->received_bytes, sess->total_size, eof, sess->committed);
        return out;
    }

    // need disk IO: submit task
    sess->in_flight = true;
    UploadIoTask task;
    task.op = eof ? UploadIoOp::CommitChunk : UploadIoOp::WriteChunk;
    task.upload_root_real = upload_root_real_;
    task.parent_dir_realpath = sess->parent_dir_realpath;
    task.tmp_basename = sess->tmp_basename;
    task.final_basename = sess->final_basename;
    task.offset = offset;
    task.chunk_bytes = std::move(*decoded);
    task.eof = eof;
    task.total_size = total_size;
    task.conn_id = conn_id;
    task.request_id = req_id;
    task.upload_id = upload_id;
    task.path_hash = sess->path_hash_hex;

    const uint64_t expected_received = offset + chunk_len;
    const actuator::common::Sha256Digest digest_copy = chunk_digest;
    const std::string upload_id_copy = upload_id;
    const std::string req_id_copy = req_id;
    const std::string path_hash_copy = sess->path_hash_hex;
    auto state_wptr = std::weak_ptr<ConnectionUploadState>(state);

    auto completion = [this, state_wptr, conn_fd, conn_id, upload_id_copy, req_id_copy, path_hash_copy,
                       offset, chunk_len, expected_received, eof, total_size, digest_copy](UploadIoResult io_res) mutable {
        // worker thread: must post to poll thread; on post false just log
        auto posted = server_.post([this, state_wptr, conn_fd, conn_id, upload_id_copy, req_id_copy, path_hash_copy,
                                    offset, chunk_len, expected_received, eof, total_size, digest_copy,
                                    io_res = std::move(io_res)]() mutable {
            auto state = state_wptr.lock();
            UploadSession* sess2 = nullptr;
            if (state) sess2 = state->Find(upload_id_copy);

            // B6: clear in_flight first
            if (sess2) {
                sess2->in_flight = false;
            }

            auto* conn = server_.find_connection(conn_fd);
            const bool conn_gone = (conn == nullptr || conn->closed());
            const bool aborted = (sess2 == nullptr) || sess2->aborted;
            const bool cleanup_pending = sess2 && sess2->cleanup_pending;

            if (conn_gone || aborted) {
                if (sess2 && !cleanup_pending) {
                    // best-effort cleanup
                    UploadIoTask ct;
                    ct.op = UploadIoOp::AbortCleanup;
                    ct.upload_root_real = upload_root_real_;
                    ct.parent_dir_realpath = sess2->parent_dir_realpath;
                    ct.tmp_basename = sess2->tmp_basename;
                    ct.final_basename = sess2->final_basename;
                    ct.conn_id = conn_id;
                    ct.upload_id = upload_id_copy;
                    ct.path_hash = path_hash_copy;
                    sess2->cleanup_pending = true;
                    bool sub = executor_.submit(std::move(ct), [logger = logger_, conn_id, upload_id_copy](UploadIoResult) {
                        Log(logger, actuator::log::LogLevel::Debug,
                            "event=file_upload_abort conn_id=" + std::to_string(conn_id) +
                                " upload_id=" + SafeId(upload_id_copy) + " reason=conn_gone cleaned=true");
                    });
                    if (!sub) {
                        std::string p = sess2->parent_dir_realpath + "/" + sess2->tmp_basename;
                        ::unlink(p.c_str());
                    }
                    if (state) state->RemoveSession(upload_id_copy);
                }
                Log(logger_, actuator::log::LogLevel::Debug,
                    "event=file_upload_drop conn_id=" + std::to_string(conn_id) + " request_id=" + SafeId(req_id_copy) +
                        " upload_id=" + SafeId(upload_id_copy) + " reason=" + (conn_gone ? "conn_gone" : "aborted"));
                return;
            }

            // normal completion
            if (!io_res.ok) {
                // failure: cleanup tmp, mark failed
                Log(logger_, actuator::log::LogLevel::Warn,
                    "event=file_upload_error conn_id=" + std::to_string(conn_id) + " request_id=" + SafeId(req_id_copy) +
                        " upload_id=" + SafeId(upload_id_copy) + " code=" + std::string(actuator::protocol::ErrorCodeString(io_res.code)) +
                        " stage=" + io_res.stage + " reason=" + io_res.reason);
                if (sess2) {
                    if (sess2->state == UploadSessionState::Receiving && state && state->active_receiving > 0) {
                        state->active_receiving--;
                    }
                    sess2->state = UploadSessionState::Failed;
                    UploadIoTask ct;
                    ct.op = UploadIoOp::AbortCleanup;
                    ct.upload_root_real = upload_root_real_;
                    ct.parent_dir_realpath = sess2->parent_dir_realpath;
                    ct.tmp_basename = sess2->tmp_basename;
                    ct.final_basename = sess2->final_basename;
                    ct.conn_id = conn_id;
                    ct.upload_id = upload_id_copy;
                    ct.path_hash = path_hash_copy;
                    sess2->cleanup_pending = true;
                    (void)executor_.submit(std::move(ct), [](UploadIoResult) {});
                    state->RemoveSession(upload_id_copy);
                }
                auto resp = MakeErr(req_id_copy, io_res.code, io_res.stage == "pre_rename_check" ? "payload.path" : "");
                auto bytes = codec_.serialize_response(resp);
                if (bytes.ok() && bytes.value.has_value()) {
                    actuator::protocol::FrameEncoder enc;
                    auto [st, frame] = enc.encode(std::span<const std::byte>(bytes.value->data(), bytes.value->size()));
                    if (st.ok()) (void)conn->send(std::span<const std::byte>(frame.data(), frame.size()));
                }
                return;
            }

            // success
            if (sess2) {
                ChunkDigest cd;
                cd.offset = offset;
                cd.size = static_cast<uint32_t>(chunk_len);
                cd.sha256 = digest_copy;
                // append if this is the next sequential chunk (not a retry - retries are handled before submit)
                bool exists = false;
                for (const auto& c : sess2->chunks) { if (c.offset == offset) { exists = true; break; } }
                if (!exists) sess2->chunks.push_back(cd);
                sess2->received_bytes = expected_received;
                if (io_res.committed) {
                    sess2->state = UploadSessionState::Committed;
                    sess2->committed = true;
                    if (sess2->state == UploadSessionState::Committed) {
                        // active_receiving was counted when receiving
                        if (state->active_receiving > 0) state->active_receiving--;
                    }
                    state->TouchCommittedLru(upload_id_copy);
                    state->TrimCommittedLru(cfg_.max_committed_records_per_conn);
                    const auto commit_level = (io_res.reason == "dir_fsync_failed")
                                                  ? actuator::log::LogLevel::Warn
                                                  : actuator::log::LogLevel::Info;
                    std::string commit_msg = "event=file_upload_commit conn_id=" + std::to_string(conn_id) +
                                             " request_id=" + SafeId(req_id_copy) + " upload_id=" + upload_id_copy +
                                             " received_bytes=" + std::to_string(sess2->received_bytes) +
                                             " total_size=" + std::to_string(total_size) + " committed=true";
                    if (!io_res.reason.empty() && io_res.reason != "ok") {
                        commit_msg += " reason=" + io_res.reason;
                    }
                    Log(logger_, commit_level, commit_msg);
                } else {
                    Log(logger_, actuator::log::LogLevel::Info,
                        "event=file_upload_chunk conn_id=" + std::to_string(conn_id) +
                            " request_id=" + SafeId(req_id_copy) + " upload_id=" + upload_id_copy +
                            " offset=" + std::to_string(offset) + " chunk_size=" + std::to_string(chunk_len) +
                            " received_bytes=" + std::to_string(sess2->received_bytes) +
                            " total_size=" + std::to_string(total_size) + " eof=" + (eof ? "true" : "false") +
                            " committed=false");
                }
            }

            bool committed_flag = io_res.committed;
            uint64_t rb = sess2 ? sess2->received_bytes : expected_received;
            auto resp = MakeOkResp(req_id_copy, upload_id_copy, offset, rb, total_size, eof, committed_flag);
            auto bytes = codec_.serialize_response(resp);
            if (!bytes.ok() || !bytes.value.has_value()) {
                Log(logger_, actuator::log::LogLevel::Error,
                    "event=file_upload_error conn_id=" + std::to_string(conn_id) + " request_id=" + SafeId(req_id_copy) +
                        " upload_id=" + SafeId(upload_id_copy) + " stage=serialize code=INTERNAL_ERROR");
                auto fallback = codec_.encode_error_response(req_id_copy, ProtocolErrorCode::InternalError);
                actuator::protocol::FrameEncoder enc;
                auto [st, frame] = enc.encode(std::span<const std::byte>(fallback.data(), fallback.size()));
                if (st.ok()) (void)conn->send(std::span<const std::byte>(frame.data(), frame.size()));
                return;
            }
            actuator::protocol::FrameEncoder enc;
            auto [st, frame] = enc.encode(std::span<const std::byte>(bytes.value->data(), bytes.value->size()));
            if (!st.ok()) {
                Log(logger_, actuator::log::LogLevel::Error,
                    "event=file_upload_error conn_id=" + std::to_string(conn_id) + " request_id=" + SafeId(req_id_copy) +
                        " upload_id=" + SafeId(upload_id_copy) + " stage=encode code=INTERNAL_ERROR");
                return;
            }
            (void)conn->send(std::span<const std::byte>(frame.data(), frame.size()));
        });

        if (!posted) {
            Log(logger_, actuator::log::LogLevel::Warn,
                "event=file_upload_drop conn_id=" + std::to_string(conn_id) +
                    " request_id=" + SafeId(req_id_copy) + " upload_id=" + SafeId(upload_id_copy) +
                    " reason=post_rejected code=" + std::string(actuator::protocol::ErrorCodeString(io_res.code)));
            // B6: do not touch session/conn; on_close/shutdown will converge
        }
    };

    const bool submitted = executor_.submit(std::move(task), std::move(completion));
    if (!submitted) {
        sess->in_flight = false;
        Log(logger_, actuator::log::LogLevel::Warn,
            "event=file_upload_reject conn_id=" + std::to_string(conn_id) + " request_id=" + SafeId(req_id) +
                " upload_id=" + upload_id + " code=BUSY reason=queue_full");
        out.has_immediate = true;
        out.immediate_response = MakeErr(req_id, ProtocolErrorCode::Busy, "payload.upload_id", "queue_full");
        return out;
    }

    out.async_started = true;
    return out;
}

}  // namespace actuator::upload