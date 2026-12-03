#include "upload/base64.hpp"
#include "common/sha256.hpp"
#include "upload/upload_dispatcher.hpp"
#include "upload/upload_executor.hpp"
#include "net/tcp_server.hpp"
#include "protocol/protocol_codec.hpp"

#include <cassert>
#include <filesystem>
#include <memory>
#include <string>
#include <unistd.h>

namespace {

using namespace actuator;

std::filesystem::path make_root(const std::string& name) {
    auto p = std::filesystem::path("/tmp/opencode/upload_disp_" + name + "_" + std::to_string(::getpid()));
    std::filesystem::remove_all(p);
    std::filesystem::create_directories(p);
    return p;
}

struct Env {
    std::filesystem::path root;
    net::TcpServer server;
    upload::UploadExecutor exec;
    protocol::ProtocolCodec codec;
    upload::UploadDispatcher disp;
    std::shared_ptr<upload::ConnectionUploadState> state;

    explicit Env(const std::string& name, upload::UploadConfig cfg_override = {})
        : root(make_root(name)),
          server(net::TcpServerConfig{"127.0.0.1", 0, 64, 10, 4096, 1024 * 1024, 128 * 1024, 50, 64, nullptr, {}}),
          exec([&] { cfg_override.upload_root = root; if (cfg_override.max_chunk_bytes == 512*1024 && cfg_override.max_file_size == 16*1024*1024){} return cfg_override; }()),
          disp(server, exec, codec, [&] { upload::UploadConfig c = cfg_override; c.upload_root = root; return c; }(), std::filesystem::canonical(root).string(), nullptr),
          state(std::make_shared<upload::ConnectionUploadState>()) {
        exec.start();
        (void)server.start();
    }
    ~Env() {
        server.stop();
        exec.stop();
        std::filesystem::remove_all(root);
    }
};

protocol::Request make_req(const std::string& id, nlohmann::json payload) {
    protocol::Request r;
    r.v = 1;
    r.id = id;
    r.type = "file.upload";
    r.payload = std::move(payload);
    return r;
}

void test_base64_and_sha256() {
    auto d = upload::Base64Decode("aGVsbG8=");
    assert(d.has_value());
    std::string s;
    for (auto b : *d) s.push_back(static_cast<char>(std::to_integer<unsigned char>(b)));
    assert(s == "hello");
    assert(!upload::Base64Decode("!!!").has_value());
    auto h = actuator::common::Sha256Hex(std::string_view("abc"));
    assert(h.size() == 64);
}

void test_reject_missing_required_fields() {
    Env e("missing");
    auto r = e.disp.Dispatch(make_req("r1", nlohmann::json::object()), 1, -1, e.state);
    assert(r.has_immediate);
    assert(r.immediate_response.code == protocol::ProtocolErrorCode::InvalidRequest);
}

void test_reject_unknown_payload_field() {
    Env e("unknown");
    nlohmann::json p = {{"upload_id","u1"},{"path","a.txt"},{"offset",0},{"total_size",1},{"data_b64","YQ=="},{"eof",true},{"x",1}};
    auto r = e.disp.Dispatch(make_req("r1", p), 1, -1, e.state);
    assert(r.has_immediate);
    assert(r.immediate_response.code == protocol::ProtocolErrorCode::InvalidRequest);
}

void test_reject_invalid_upload_id() {
    Env e("uid");
    nlohmann::json p = {{"upload_id","bad/id"},{"path","a.txt"},{"offset",0},{"total_size",1},{"data_b64","YQ=="},{"eof",true}};
    auto r = e.disp.Dispatch(make_req("r1", p), 1, -1, e.state);
    assert(r.has_immediate);
    assert(r.immediate_response.code == protocol::ProtocolErrorCode::InvalidRequest);
}

void test_reject_invalid_base64() {
    Env e("b64");
    nlohmann::json p = {{"upload_id","u1"},{"path","a.txt"},{"offset",0},{"total_size",1},{"data_b64","!!!"},{"eof",true}};
    auto r = e.disp.Dispatch(make_req("r1", p), 1, -1, e.state);
    assert(r.has_immediate);
    assert(r.immediate_response.code == protocol::ProtocolErrorCode::InvalidRequest);
}

void test_reject_chunk_over_max() {
    upload::UploadConfig cfg;
    cfg.max_chunk_bytes = 4;
    Env e("chunkmax", cfg);
    nlohmann::json p = {{"upload_id","u1"},{"path","a.txt"},{"offset",0},{"total_size",5},{"data_b64","aGVsbG8="},{"eof",true}};
    auto r = e.disp.Dispatch(make_req("r1", p), 1, -1, e.state);
    assert(r.has_immediate);
    assert(r.immediate_response.code == protocol::ProtocolErrorCode::LimitExceeded);
}

void test_path_traversal_rejected() {
    Env e("trav");
    nlohmann::json p = {{"upload_id","u1"},{"path","../etc/passwd"},{"offset",0},{"total_size",1},{"data_b64","YQ=="},{"eof",true}};
    auto r = e.disp.Dispatch(make_req("r1", p), 1, -1, e.state);
    assert(r.has_immediate);
    assert(r.immediate_response.code == protocol::ProtocolErrorCode::InvalidRequest);
}

void test_metadata_conflict_immediate() {
    Env e("conflict");
    // create a session manually as Receiving with different path
    auto s = std::make_shared<upload::UploadSession>();
    s->upload_id = "u1"; s->relative_canonical = "other.txt"; s->path_hash_hex = actuator::common::Sha256Hex(std::string_view("other.txt"));
    s->parent_dir_realpath = std::filesystem::canonical(e.root).string(); s->final_basename = "other.txt";
    s->tmp_basename = ".actupload_x.tmp"; s->total_size = 1; s->received_bytes = 0; s->state = upload::UploadSessionState::Receiving;
    e.state->sessions["u1"] = s; e.state->active_receiving = 1;
    nlohmann::json p = {{"upload_id","u1"},{"path","a.txt"},{"offset",0},{"total_size",1},{"data_b64","YQ=="},{"eof",true}};
    auto r = e.disp.Dispatch(make_req("r1", p), 1, -1, e.state);
    assert(r.has_immediate);
    assert(r.immediate_response.code == protocol::ProtocolErrorCode::Conflict);
}

void test_idempotent_retry_any_received_chunk_immediate() {
    Env e("retryany");
    auto s = std::make_shared<upload::UploadSession>();
    s->upload_id = "u1"; s->relative_canonical = "a.txt"; s->path_hash_hex = actuator::common::Sha256Hex(std::string_view("a.txt"));
    s->parent_dir_realpath = std::filesystem::canonical(e.root).string(); s->final_basename = "a.txt";
    s->tmp_basename = ".actupload_x.tmp"; s->total_size = 4; s->received_bytes = 2; s->state = upload::UploadSessionState::Receiving;
    upload::ChunkDigest cd; cd.offset = 0; cd.size = 2; cd.sha256 = actuator::common::Sha256(std::vector<std::byte>{std::byte{'a'}, std::byte{'b'}});
    s->chunks.push_back(cd);
    e.state->sessions["u1"] = s; e.state->active_receiving = 1;
    nlohmann::json p = {{"upload_id","u1"},{"path","a.txt"},{"offset",0},{"total_size",4},{"data_b64","YWI="},{"eof",false}};
    auto r = e.disp.Dispatch(make_req("r1", p), 1, -1, e.state);
    assert(r.has_immediate);
    assert(r.immediate_response.ok == true);
    assert(r.immediate_response.data.value("received_bytes", (uint64_t)0) == 2);
}

void test_same_offset_different_data_conflict() {
    Env e("diffdata");
    auto s = std::make_shared<upload::UploadSession>();
    s->upload_id = "u1"; s->relative_canonical = "a.txt"; s->path_hash_hex = actuator::common::Sha256Hex(std::string_view("a.txt"));
    s->parent_dir_realpath = std::filesystem::canonical(e.root).string(); s->final_basename = "a.txt";
    s->tmp_basename = ".actupload_x.tmp"; s->total_size = 4; s->received_bytes = 2; s->state = upload::UploadSessionState::Receiving;
    upload::ChunkDigest cd; cd.offset = 0; cd.size = 2; cd.sha256 = actuator::common::Sha256(std::vector<std::byte>{std::byte{'a'}, std::byte{'b'}});
    s->chunks.push_back(cd);
    e.state->sessions["u1"] = s; e.state->active_receiving = 1;
    nlohmann::json p = {{"upload_id","u1"},{"path","a.txt"},{"offset",0},{"total_size",4},{"data_b64","YWM="},{"eof",false}}; // "ac"
    auto r = e.disp.Dispatch(make_req("r1", p), 1, -1, e.state);
    assert(r.has_immediate);
    assert(r.immediate_response.code == protocol::ProtocolErrorCode::Conflict);
}

void test_committed_lru_eviction_returns_conflict_expired() {
    upload::UploadConfig cfg;
    cfg.max_committed_records_per_conn = 1;
    Env e("lru", cfg);
    auto c1 = std::make_shared<upload::UploadSession>();
    c1->upload_id="u1"; c1->relative_canonical="a.txt"; c1->path_hash_hex=actuator::common::Sha256Hex(std::string_view("a.txt"));
    c1->parent_dir_realpath=std::filesystem::canonical(e.root).string(); c1->final_basename="a.txt"; c1->tmp_basename=".t1";
    c1->total_size=1; c1->received_bytes=1; c1->state=upload::UploadSessionState::Committed; c1->committed=true;
    upload::ChunkDigest cd; cd.offset=0; cd.size=1; cd.sha256=actuator::common::Sha256(std::vector<std::byte>{std::byte{'a'}});
    c1->chunks.push_back(cd);
    e.state->sessions["u1"]=c1; e.state->TouchCommittedLru("u1");

    auto c2 = std::make_shared<upload::UploadSession>();
    c2->upload_id="u2"; c2->relative_canonical="b.txt"; c2->path_hash_hex=actuator::common::Sha256Hex(std::string_view("b.txt"));
    c2->parent_dir_realpath=std::filesystem::canonical(e.root).string(); c2->final_basename="b.txt"; c2->tmp_basename=".t2";
    c2->total_size=1; c2->received_bytes=1; c2->state=upload::UploadSessionState::Committed; c2->committed=true;
    c2->chunks.push_back(cd);
    e.state->sessions["u2"]=c2; e.state->TouchCommittedLru("u2");
    e.state->TrimCommittedLru(1); // should evict u1

    // u1 evicted, non-zero offset retry cannot prove consistency
    nlohmann::json p = {{"upload_id","u1"},{"path","a.txt"},{"offset",0},{"total_size",1},{"data_b64","YQ=="},{"eof",true}};
    // offset==0 on missing id is a fresh create by implementation; use a non-first-chunk shape is impossible for total_size==1.
    // Use a two-chunk scenario: evicted session, retry second chunk.
    auto c3 = std::make_shared<upload::UploadSession>();
    c3->upload_id="u3"; c3->relative_canonical="c.txt"; c3->path_hash_hex=actuator::common::Sha256Hex(std::string_view("c.txt"));
    c3->parent_dir_realpath=std::filesystem::canonical(e.root).string(); c3->final_basename="c.txt"; c3->tmp_basename=".t3";
    c3->total_size=2; c3->received_bytes=2; c3->state=upload::UploadSessionState::Committed; c3->committed=true;
    upload::ChunkDigest cd0; cd0.offset=0; cd0.size=1; cd0.sha256=actuator::common::Sha256(std::vector<std::byte>{std::byte{'a'}});
    upload::ChunkDigest cd1; cd1.offset=1; cd1.size=1; cd1.sha256=actuator::common::Sha256(std::vector<std::byte>{std::byte{'b'}});
    c3->chunks.push_back(cd0); c3->chunks.push_back(cd1);
    e.state->sessions["u3"]=c3; e.state->TouchCommittedLru("u3");
    e.state->TrimCommittedLru(1); // evicts u2 (u3 most recent)

    nlohmann::json p2 = {{"upload_id","u2"},{"path","b.txt"},{"offset",0},{"total_size",1},{"data_b64","YQ=="},{"eof",true}};
    // offset==0 missing session creates new - acceptable per design first-chunk. For a clear evicted retry, use offset!=0 on a multi-chunk.
    // Simulate: evicted u1 had 2 bytes, retry offset 1
    e.state->sessions.clear(); e.state->committed_lru.clear(); e.state->active_receiving = 0;
    auto e1 = std::make_shared<upload::UploadSession>();
    e1->upload_id="ue"; e1->relative_canonical="e.txt"; e1->path_hash_hex=actuator::common::Sha256Hex(std::string_view("e.txt"));
    e1->parent_dir_realpath=std::filesystem::canonical(e.root).string(); e1->final_basename="e.txt"; e1->tmp_basename=".te";
    e1->total_size=2; e1->received_bytes=2; e1->state=upload::UploadSessionState::Committed; e1->committed=true;
    e1->chunks.push_back(cd0); e1->chunks.push_back(cd1);
    e.state->sessions["ue"]=e1; e.state->TouchCommittedLru("ue");
    auto e2 = std::make_shared<upload::UploadSession>();
    e2->upload_id="uf"; e2->relative_canonical="f.txt"; e2->path_hash_hex=actuator::common::Sha256Hex(std::string_view("f.txt"));
    e2->parent_dir_realpath=std::filesystem::canonical(e.root).string(); e2->final_basename="f.txt"; e2->tmp_basename=".tf";
    e2->total_size=1; e2->received_bytes=1; e2->state=upload::UploadSessionState::Committed; e2->committed=true;
    e2->chunks.push_back(cd0);
    e.state->sessions["uf"]=e2; e.state->TouchCommittedLru("uf");
    e.state->TrimCommittedLru(1); // evicts ue

    nlohmann::json p3 = {{"upload_id","ue"},{"path","e.txt"},{"offset",1},{"total_size",2},{"data_b64","Yg=="},{"eof",true}};
    auto r = e.disp.Dispatch(make_req("r1", p3), 1, -1, e.state);
    assert(r.has_immediate);
    assert(r.immediate_response.code == protocol::ProtocolErrorCode::Conflict);
    assert(r.immediate_response.error.has_value());
    assert((*r.immediate_response.error).value("reason", "") == "upload_session_expired");
    (void)p; (void)p2;
}

void test_busy_when_same_upload_inflight() {
    Env e("busy");
    auto s = std::make_shared<upload::UploadSession>();
    s->upload_id="u1"; s->relative_canonical="a.txt"; s->path_hash_hex=actuator::common::Sha256Hex(std::string_view("a.txt"));
    s->parent_dir_realpath=std::filesystem::canonical(e.root).string(); s->final_basename="a.txt"; s->tmp_basename=".t";
    s->total_size=2; s->received_bytes=0; s->state=upload::UploadSessionState::Receiving; s->in_flight=true;
    e.state->sessions["u1"]=s; e.state->active_receiving=1;
    nlohmann::json p = {{"upload_id","u1"},{"path","a.txt"},{"offset",0},{"total_size",2},{"data_b64","YQ=="},{"eof",false}};
    auto r = e.disp.Dispatch(make_req("r1", p), 1, -1, e.state);
    assert(r.has_immediate);
    assert(r.immediate_response.code == protocol::ProtocolErrorCode::Busy);
}

void test_committed_consistent_eof_retry() {
    Env e("eofretry");
    auto s = std::make_shared<upload::UploadSession>();
    s->upload_id="u1"; s->relative_canonical="a.txt"; s->path_hash_hex=actuator::common::Sha256Hex(std::string_view("a.txt"));
    s->parent_dir_realpath=std::filesystem::canonical(e.root).string(); s->final_basename="a.txt"; s->tmp_basename=".t";
    s->total_size=1; s->received_bytes=1; s->state=upload::UploadSessionState::Committed; s->committed=true;
    upload::ChunkDigest cd; cd.offset=0; cd.size=1; cd.sha256=actuator::common::Sha256(std::vector<std::byte>{std::byte{'a'}});
    s->chunks.push_back(cd);
    e.state->sessions["u1"]=s; e.state->TouchCommittedLru("u1");
    nlohmann::json p = {{"upload_id","u1"},{"path","a.txt"},{"offset",0},{"total_size",1},{"data_b64","YQ=="},{"eof",true}};
    auto r = e.disp.Dispatch(make_req("r1", p), 1, -1, e.state);
    assert(r.has_immediate);
    assert(r.immediate_response.ok);
    assert(r.immediate_response.data.value("committed", false) == true);
}

}  // namespace

int main() {
    test_base64_and_sha256();
    test_reject_missing_required_fields();
    test_reject_unknown_payload_field();
    test_reject_invalid_upload_id();
    test_reject_invalid_base64();
    test_reject_chunk_over_max();
    test_path_traversal_rejected();
    test_metadata_conflict_immediate();
    test_idempotent_retry_any_received_chunk_immediate();
    test_same_offset_different_data_conflict();
    test_committed_lru_eviction_returns_conflict_expired();
    test_busy_when_same_upload_inflight();
    test_committed_consistent_eof_retry();
    return 0;
}
