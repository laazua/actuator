#include "auth/auth_gate.hpp"
#include "auth/auth_state.hpp"
#include "auth/authenticator.hpp"
#include "command/command_dispatcher.hpp"
#include "command/command_executor.hpp"
#include "net/tcp_server.hpp"
#include "protocol/frame_codec.hpp"
#include "protocol/protocol_codec.hpp"
#include "upload/upload_dispatcher.hpp"
#include "upload/upload_executor.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <any>
#include <atomic>
#include <cassert>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

int connect_to(uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    return fd;
}

void set_recv_timeout(int fd, int ms) {
    timeval tv{};
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

bool send_all(int fd, std::span<const std::byte> data) {
    size_t sent = 0;
    while (sent < data.size()) {
        ssize_t n = ::send(fd, reinterpret_cast<const char*>(data.data()) + sent, data.size() - sent, MSG_NOSIGNAL);
        if (n > 0) { sent += static_cast<size_t>(n); continue; }
        if (n < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

std::vector<std::byte> recv_some(int fd, size_t max_bytes = 8192, int timeout_ms = 500) {
    set_recv_timeout(fd, timeout_ms);
    std::vector<std::byte> out(max_bytes);
    ssize_t n = ::recv(fd, out.data(), max_bytes, 0);
    if (n <= 0) { out.clear(); return out; }
    out.resize(static_cast<size_t>(n));
    return out;
}

bool wait_until(const std::function<bool()>& pred, int timeout_ms = 5000) {
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    while (Clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return pred();
}

std::vector<std::byte> to_bytes(std::string_view s) {
    std::vector<std::byte> out(s.size());
    for (size_t i = 0; i < s.size(); ++i) out[i] = static_cast<std::byte>(static_cast<unsigned char>(s[i]));
    return out;
}
std::string to_string(const std::vector<std::byte>& b) {
    std::string s(b.size(), '\0');
    for (size_t i = 0; i < b.size(); ++i) s[i] = static_cast<char>(std::to_integer<unsigned char>(b[i]));
    return s;
}
std::vector<std::byte> encode_frame(std::string_view body) {
    actuator::protocol::FrameEncoder enc;
    auto b = to_bytes(body);
    auto [st, frame] = enc.encode(std::span<const std::byte>(b.data(), b.size()));
    assert(st.ok());
    return frame;
}

struct DecodedResponse {
    bool ok = false;
    std::string id;
    std::string code;
    std::string msg;
    nlohmann::json data = nlohmann::json::object();
    nlohmann::json error = nlohmann::json::object();
    bool has_error = false;
};

DecodedResponse parse_response_body(const std::vector<std::byte>& body) {
    auto j = nlohmann::json::parse(to_string(body));
    DecodedResponse r;
    r.ok = j.value("ok", false);
    r.id = j.value("id", std::string{});
    r.code = j.value("code", std::string{});
    r.msg = j.value("msg", std::string{});
    if (j.contains("data") && j["data"].is_object()) r.data = j["data"];
    if (j.contains("error") && j["error"].is_object()) { r.error = j["error"]; r.has_error = true; }
    return r;
}

void send_frame(int fd, std::string_view req_json) {
    auto frame = encode_frame(req_json);
    assert(send_all(fd, std::span<const std::byte>(frame.data(), frame.size())));
}

bool recv_one_response(int fd, DecodedResponse& out, int timeout_ms = 5000) {
    actuator::protocol::FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    const bool got = wait_until([&] {
        auto chunk = recv_some(fd, 8192, 200);
        if (!chunk.empty()) {
            auto st = dec.push(std::span<const std::byte>(chunk.data(), chunk.size()), frames);
            assert(st.ok());
        }
        return !frames.empty();
    }, timeout_ms);
    if (!got) return false;
    out = parse_response_body(frames[0]);
    return true;
}

DecodedResponse request(int fd, std::string_view req_json, int timeout_ms = 5000) {
    send_frame(fd, req_json);
    DecodedResponse r;
    bool ok = recv_one_response(fd, r, timeout_ms);
    assert(ok);
    return r;
}

void run_server(actuator::net::TcpServer& server, std::atomic<bool>& running) {
    running.store(true);
    while (running.load()) {
        auto st = server.poll(20);
        if (!st.ok() || !server.running()) break;
    }
    running.store(false);
}

struct DispatchContext {
    actuator::command::CommandExecutor* exec = nullptr;
    actuator::command::CommandDispatcher* disp = nullptr;
    actuator::upload::UploadExecutor* upload_exec = nullptr;
    actuator::upload::UploadDispatcher* upload_disp = nullptr;
};

actuator::net::Callbacks make_callbacks(std::shared_ptr<DispatchContext> dctx) {
    auto auth = actuator::auth::Authenticator::Create(actuator::auth::AuthConfig{"admin", "s3cret", 256, 256});
    assert(auth.ok());
    auto gate = std::make_shared<actuator::auth::AuthGate>(std::move(*auth.value), nullptr);

    actuator::net::Callbacks cbs;
    cbs.on_accept = [](actuator::net::Connection& conn) {
        auto state = std::make_shared<actuator::auth::ConnectionProtocolState>();
        state->decoder = std::make_shared<actuator::protocol::FrameDecoder>();
        conn.context() = state;
    };
    cbs.on_data = [gate, dctx](actuator::net::Connection& conn, std::span<const std::byte> data) {
        auto& state = *std::any_cast<std::shared_ptr<actuator::auth::ConnectionProtocolState>&>(conn.context());
        static thread_local actuator::protocol::ProtocolCodec codec;
        actuator::protocol::FrameEncoder encoder;
        std::vector<std::vector<std::byte>> frames;
        auto st = state.decoder->push(data, frames);
        if (!st.ok()) { conn.close(); return; }
        for (auto& body : frames) {
            auto req = codec.parse_request(std::span<const std::byte>(body.data(), body.size()));
            actuator::protocol::Response resp;
            bool send_resp = true;
            if (!req.ok()) {
                resp = codec.make_error(req.error.request_id, req.error.code, req.error.msg, req.error.field);
            } else {
                auto gr = gate->Process(state.auth, *req.value, conn.id());
                if (gr.handled) {
                    resp = std::move(gr.response);
                } else if (req.value->type == "command.exec" && dctx && dctx->disp) {
                    auto dr = dctx->disp->Dispatch(*req.value, conn.id(), conn.fd());
                    if (dr.async_started) send_resp = false;
                    else if (dr.has_immediate) resp = std::move(dr.immediate_response);
                    else resp = codec.make_ok(req.value->id, nlohmann::json::object());
                } else if (req.value->type == "file.upload" && dctx && dctx->upload_disp) {
                    if (!state.uploads) state.uploads = std::make_shared<actuator::upload::ConnectionUploadState>();
                    auto ur = dctx->upload_disp->Dispatch(*req.value, conn.id(), conn.fd(), state.uploads);
                    if (ur.async_started) send_resp = false;
                    else if (ur.has_immediate) resp = std::move(ur.immediate_response);
                    else resp = codec.make_ok(req.value->id, nlohmann::json::object());
                } else {
                    resp = codec.make_ok(req.value->id, nlohmann::json::object());
                }
            }
            if (!send_resp) continue;
            auto bytes = codec.serialize_response(resp);
            assert(bytes.ok());
            auto [est, out] = encoder.encode(std::span<const std::byte>(bytes.value->data(), bytes.value->size()));
            assert(est.ok());
            auto sst = conn.send(std::span<const std::byte>(out.data(), out.size()));
            assert(sst.ok());
        }
    };
    cbs.on_close = [dctx](actuator::net::Connection& conn, std::string_view) {
        try {
            auto& state = *std::any_cast<std::shared_ptr<actuator::auth::ConnectionProtocolState>&>(conn.context());
            if (dctx && dctx->upload_disp && state.uploads) dctx->upload_disp->AbortConnectionUploads(*state.uploads, conn.id());
        } catch (...) {}
        conn.context().reset();
    };
    return cbs;
}

struct TestServer {
    std::filesystem::path root;
    std::shared_ptr<DispatchContext> dctx;
    actuator::command::CommandExecConfig ecfg;
    actuator::upload::UploadConfig ucfg;
    std::unique_ptr<actuator::command::CommandExecutor> exec;
    std::unique_ptr<actuator::upload::UploadExecutor> uexec;
    std::unique_ptr<actuator::net::TcpServer> server;
    std::unique_ptr<actuator::command::CommandDispatcher> disp;
    std::unique_ptr<actuator::upload::UploadDispatcher> udisp;
    std::atomic<bool> running{false};
    std::thread th;

    explicit TestServer(actuator::upload::UploadConfig ucfg_ov = {}, const std::string& name = "ts")
        : root(std::filesystem::path("/tmp/opencode/upload_it_" + name + "_" + std::to_string(::getpid()))),
          dctx(std::make_shared<DispatchContext>()), ucfg(ucfg_ov) {
        std::filesystem::remove_all(root);
        std::filesystem::create_directories(root);
        ucfg.upload_root = root;
        exec = std::make_unique<actuator::command::CommandExecutor>(ecfg);
        uexec = std::make_unique<actuator::upload::UploadExecutor>(ucfg);
        uexec->start();
        actuator::net::TcpServerConfig scfg;
        scfg.bind_address = "127.0.0.1"; scfg.port = 0;
        server = std::make_unique<actuator::net::TcpServer>(scfg, make_callbacks(dctx));
        actuator::protocol::ProtocolCodec codec;
        disp = std::make_unique<actuator::command::CommandDispatcher>(*server, *exec, codec, ecfg);
        udisp = std::make_unique<actuator::upload::UploadDispatcher>(*server, *uexec, codec, ucfg, std::filesystem::canonical(root).string());
        dctx->exec = exec.get(); dctx->disp = disp.get();
        dctx->upload_exec = uexec.get(); dctx->upload_disp = udisp.get();
        assert(server->start().ok());
        th = std::thread([this] { run_server(*server, running); });
        assert(wait_until([this] { return running.load(); }));
    }

    uint16_t port() const { return server->local_port(); }

    void stop() {
        server->stop();
        if (th.joinable()) th.join();
        exec->stop();
        uexec->stop();
    }
    ~TestServer() {
        if (server && server->running()) stop();
        else if (th.joinable()) { server->stop(); th.join(); }
        if (exec) exec->stop();
        if (uexec) uexec->stop();
        std::filesystem::remove_all(root);
    }
};

void login(int fd) {
    auto r = request(fd, R"({"v":1,"id":"login","type":"auth.login","payload":{"username":"admin","credential":"s3cret"}})");
    assert(r.ok && r.code == "OK");
}

void test_unauth_file_upload_rejected() {
    TestServer ts({}, "unauth");
    int fd = connect_to(ts.port());
    auto r = request(fd, R"({"v":1,"id":"u1","type":"file.upload","payload":{"upload_id":"u1","path":"a.txt","offset":0,"total_size":1,"data_b64":"YQ==","eof":true}})");
    assert(!r.ok && r.code == "UNAUTHORIZED");
    ::close(fd); ts.stop();
}

void test_auth_then_single_chunk_upload_commit() {
    TestServer ts({}, "single");
    int fd = connect_to(ts.port());
    login(fd);
    auto r = request(fd, R"({"v":1,"id":"u1","type":"file.upload","payload":{"upload_id":"u1","path":"hello.txt","offset":0,"total_size":5,"data_b64":"aGVsbG8=","eof":true}})");
    assert(r.ok);
    assert(r.data.value("committed", false) == true);
    std::ifstream in(ts.root / "hello.txt");
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    assert(content == "hello");
    ::close(fd); ts.stop();
}

void test_multi_chunk_upload_commit() {
    TestServer ts({}, "multi");
    int fd = connect_to(ts.port());
    login(fd);
    auto r1 = request(fd, R"({"v":1,"id":"u1","type":"file.upload","payload":{"upload_id":"u1","path":"m.txt","offset":0,"total_size":6,"data_b64":"YWJj","eof":false}})");
    assert(r1.ok); assert(r1.data.value("committed", true) == false); assert(r1.data.value("received_bytes", (uint64_t)0) == 3);
    auto r2 = request(fd, R"({"v":1,"id":"u2","type":"file.upload","payload":{"upload_id":"u1","path":"m.txt","offset":3,"total_size":6,"data_b64":"ZGVm","eof":true}})");
    assert(r2.ok); assert(r2.data.value("committed", false) == true);
    std::ifstream in(ts.root / "m.txt");
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    assert(content == "abcdef");
    ::close(fd); ts.stop();
}

void test_path_traversal_rejected() {
    TestServer ts({}, "trav");
    int fd = connect_to(ts.port());
    login(fd);
    auto r = request(fd, R"({"v":1,"id":"u1","type":"file.upload","payload":{"upload_id":"u1","path":"../escape.txt","offset":0,"total_size":1,"data_b64":"YQ==","eof":true}})");
    assert(!r.ok); assert(r.code == "INVALID_REQUEST");
    ::close(fd); ts.stop();
}

void test_symlink_escape_rejected() {
    TestServer ts({}, "sym");
    auto outside = std::filesystem::path("/tmp/opencode/upload_outside_it_" + std::to_string(::getpid()));
    std::filesystem::remove_all(outside);
    std::filesystem::create_directories(outside);
    std::filesystem::create_directory_symlink(outside, ts.root / "link");
    int fd = connect_to(ts.port());
    login(fd);
    auto r = request(fd, R"({"v":1,"id":"u1","type":"file.upload","payload":{"upload_id":"u1","path":"link/evil.txt","offset":0,"total_size":1,"data_b64":"YQ==","eof":true}})");
    assert(!r.ok);
    assert(r.code == "INVALID_REQUEST" || r.code == "NOT_FOUND");
    ::close(fd); ts.stop();
    std::filesystem::remove_all(outside);
}

void test_idempotent_retry_any_received_chunk() {
    TestServer ts({}, "retry");
    int fd = connect_to(ts.port());
    login(fd);
    auto r1 = request(fd, R"({"v":1,"id":"u1","type":"file.upload","payload":{"upload_id":"u1","path":"r.txt","offset":0,"total_size":4,"data_b64":"YWI=","eof":false}})");
    assert(r1.ok);
    auto r2 = request(fd, R"({"v":1,"id":"u2","type":"file.upload","payload":{"upload_id":"u1","path":"r.txt","offset":2,"total_size":4,"data_b64":"Y2Q=","eof":true}})");
    assert(r2.ok && r2.data.value("committed", false) == true);
    // retry first chunk - should be idempotent ok
    auto r3 = request(fd, R"({"v":1,"id":"u3","type":"file.upload","payload":{"upload_id":"u1","path":"r.txt","offset":0,"total_size":4,"data_b64":"YWI=","eof":false}})");
    assert(r3.ok);
    std::ifstream in(ts.root / "r.txt");
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    assert(content == "abcd");
    ::close(fd); ts.stop();
}

void test_conflict_same_offset_different_data_real() {
    TestServer ts({}, "diff2");
    int fd = connect_to(ts.port());
    login(fd);
    auto r1 = request(fd, R"({"v":1,"id":"u1","type":"file.upload","payload":{"upload_id":"u1","path":"c.txt","offset":0,"total_size":4,"data_b64":"YWI=","eof":false}})");
    assert(r1.ok);
    auto r2 = request(fd, R"({"v":1,"id":"u2","type":"file.upload","payload":{"upload_id":"u1","path":"c.txt","offset":0,"total_size":4,"data_b64":"YWM=","eof":false}})");
    assert(!r2.ok);
    assert(r2.code == "CONFLICT");
    ::close(fd); ts.stop();
}

void test_conflict_metadata_mismatch() {
    TestServer ts({}, "meta");
    int fd = connect_to(ts.port());
    login(fd);
    auto r1 = request(fd, R"({"v":1,"id":"u1","type":"file.upload","payload":{"upload_id":"u1","path":"a.txt","offset":0,"total_size":4,"data_b64":"YWI=","eof":false}})");
    assert(r1.ok);
    auto r2 = request(fd, R"({"v":1,"id":"u2","type":"file.upload","payload":{"upload_id":"u1","path":"b.txt","offset":2,"total_size":4,"data_b64":"Y2Q=","eof":true}})");
    assert(!r2.ok);
    assert(r2.code == "CONFLICT");
    ::close(fd); ts.stop();
}

void test_eof_repeat_after_committed() {
    TestServer ts({}, "eofrep");
    int fd = connect_to(ts.port());
    login(fd);
    auto r1 = request(fd, R"({"v":1,"id":"u1","type":"file.upload","payload":{"upload_id":"u1","path":"e.txt","offset":0,"total_size":2,"data_b64":"YWI=","eof":true}})");
    assert(r1.ok && r1.data.value("committed", false));
    auto r2 = request(fd, R"({"v":1,"id":"u2","type":"file.upload","payload":{"upload_id":"u1","path":"e.txt","offset":0,"total_size":2,"data_b64":"YWI=","eof":true}})");
    assert(r2.ok);
    assert(r2.data.value("committed", false) == true);
    std::ifstream in(ts.root / "e.txt");
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    assert(content == "ab");
    ::close(fd); ts.stop();
}

void test_disconnect_cleans_temp() {
    TestServer ts({}, "disc");
    int fd = connect_to(ts.port());
    login(fd);
    auto r1 = request(fd, R"({"v":1,"id":"u1","type":"file.upload","payload":{"upload_id":"u1","path":"d.txt","offset":0,"total_size":4,"data_b64":"YWI=","eof":false}})");
    assert(r1.ok);
    ::close(fd);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    // no committed file, and temp should be cleaned
    assert(!std::filesystem::exists(ts.root / "d.txt"));
    // check no leftover .actupload_*.tmp
    for (auto& ent : std::filesystem::recursive_directory_iterator(ts.root)) {
        if (ent.is_regular_file()) {
            auto name = ent.path().filename().string();
            assert(name.find(".actupload_") == std::string::npos);
        }
    }
    ts.stop();
}

void test_concurrent_connections_isolated_ok() {
    TestServer ts({}, "iso3");
    int fd1 = connect_to(ts.port());
    int fd2 = connect_to(ts.port());
    login(fd1); login(fd2);
    auto a1 = request(fd1, R"({"v":1,"id":"a1","type":"file.upload","payload":{"upload_id":"u1","path":"a.txt","offset":0,"total_size":1,"data_b64":"YQ==","eof":true}})");
    auto b1 = request(fd2, R"({"v":1,"id":"b1","type":"file.upload","payload":{"upload_id":"u1","path":"b.txt","offset":0,"total_size":1,"data_b64":"Yg==","eof":true}})");
    assert(a1.ok && a1.data.value("committed", false));
    assert(b1.ok && b1.data.value("committed", false));
    std::ifstream ia(ts.root / "a.txt"), ib(ts.root / "b.txt");
    std::string ca((std::istreambuf_iterator<char>(ia)), std::istreambuf_iterator<char>());
    std::string cb((std::istreambuf_iterator<char>(ib)), std::istreambuf_iterator<char>());
    assert(ca == "a" && cb == "b");
    ::close(fd1); ::close(fd2); ts.stop();
}

void test_invalid_base64_rejected() {
    TestServer ts({}, "badb64");
    int fd = connect_to(ts.port());
    login(fd);
    auto r = request(fd, R"({"v":1,"id":"u1","type":"file.upload","payload":{"upload_id":"u1","path":"x.txt","offset":0,"total_size":1,"data_b64":"!!!","eof":true}})");
    assert(!r.ok && r.code == "INVALID_REQUEST");
    ::close(fd); ts.stop();
}

void test_oversize_rejected() {
    actuator::upload::UploadConfig cfg;
    cfg.max_file_size = 4;
    cfg.max_chunk_bytes = 4;
    TestServer ts(cfg, "size");
    int fd = connect_to(ts.port());
    login(fd);
    auto r = request(fd, R"({"v":1,"id":"u1","type":"file.upload","payload":{"upload_id":"u1","path":"x.txt","offset":0,"total_size":5,"data_b64":"aGVsbG8=","eof":true}})");
    assert(!r.ok);
    assert(r.code == "LIMIT_EXCEEDED" || r.code == "INVALID_REQUEST");
    ::close(fd); ts.stop();
}

void test_sticky_split_frames() {
    TestServer ts({}, "sticky");
    int fd = connect_to(ts.port());
    auto f1 = encode_frame(R"({"v":1,"id":"l1","type":"auth.login","payload":{"username":"admin","credential":"s3cret"}})");
    auto f2 = encode_frame(R"({"v":1,"id":"u1","type":"file.upload","payload":{"upload_id":"u1","path":"s.txt","offset":0,"total_size":1,"data_b64":"YQ==","eof":true}})");
    std::vector<std::byte> wire;
    wire.insert(wire.end(), f1.begin(), f1.end());
    wire.insert(wire.end(), f2.begin(), f2.end());
    assert(send_all(fd, std::span<const std::byte>(wire.data(), wire.size())));

    actuator::protocol::FrameDecoder dec;
    std::vector<std::vector<std::byte>> frames;
    const bool got = wait_until([&] {
        auto chunk = recv_some(fd, 4096, 200);
        if (!chunk.empty()) {
            auto st = dec.push(std::span<const std::byte>(chunk.data(), chunk.size()), frames);
            assert(st.ok());
        }
        return frames.size() >= 2;
    });
    assert(got);
    auto r1 = parse_response_body(frames[0]);
    auto r2 = parse_response_body(frames[1]);
    assert(r1.id == "l1" && r1.code == "OK");
    assert(r2.id == "u1" && r2.ok && r2.data.value("committed", false));
    ::close(fd); ts.stop();
}

void test_server_stop_during_inflight_no_crash() {
    TestServer ts({}, "stop");
    int fd = connect_to(ts.port());
    login(fd);
    // send upload but don't wait long; then stop
    send_frame(fd, R"({"v":1,"id":"u1","type":"file.upload","payload":{"upload_id":"u1","path":"slow.txt","offset":0,"total_size":1,"data_b64":"YQ==","eof":true}})");
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    ts.stop();
    ::close(fd);
}

void upload_server_stop_during_inflight_post_false_converges() {
    TestServer ts({}, "postfalse");
    int fd = connect_to(ts.port());
    login(fd);

    ts.server->set_fail_post_for_test(true);

    send_frame(fd, R"({"v":1,"id":"u1","type":"file.upload","payload":{"upload_id":"u1","path":"pf.txt","offset":0,"total_size":1,"data_b64":"YQ==","eof":true}})");

    // Give worker time to finish IO and hit post()==false.
    std::this_thread::sleep_for(std::chrono::milliseconds(300));

    // No response should be delivered because completion post failed.
    auto chunk = recv_some(fd, 4096, 200);
    assert(chunk.empty());

    // Trigger close path; B6 should converge in_flight and cleanup tmp.
    ::close(fd);
    std::this_thread::sleep_for(std::chrono::milliseconds(300));

    for (auto& ent : std::filesystem::recursive_directory_iterator(ts.root)) {
        if (ent.is_regular_file()) {
            const auto name = ent.path().filename().string();
            assert(name.find(".actupload_") == std::string::npos);
        }
    }

    ts.server->set_fail_post_for_test(false);
    ts.stop();
}

}  // namespace

int main() {
    test_unauth_file_upload_rejected();
    test_auth_then_single_chunk_upload_commit();
    test_multi_chunk_upload_commit();
    test_path_traversal_rejected();
    test_symlink_escape_rejected();
    test_idempotent_retry_any_received_chunk();
    test_conflict_same_offset_different_data_real();
    test_conflict_metadata_mismatch();
    test_eof_repeat_after_committed();
    test_disconnect_cleans_temp();
    test_concurrent_connections_isolated_ok();
    test_invalid_base64_rejected();
    test_oversize_rejected();
    test_sticky_split_frames();
    test_server_stop_during_inflight_no_crash();
    upload_server_stop_during_inflight_post_false_converges();
    return 0;
}
