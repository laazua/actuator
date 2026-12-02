#include "upload/upload_path.hpp"
#include "upload/upload_config.hpp"

#include <cassert>
#include <filesystem>
#include <fstream>
#include <string>
#include <unistd.h>

namespace {

std::filesystem::path make_tmp_root(const std::string& name) {
    auto base = std::filesystem::path("/tmp/opencode/upload_path_test_" + name + "_" + std::to_string(::getpid()));
    std::filesystem::remove_all(base);
    std::filesystem::create_directories(base);
    return base;
}

void test_accept_simple_relative_path() {
    auto root = make_tmp_root("simple");
    std::filesystem::create_directories(root / "a");
    auto r = actuator::upload::ValidateAndResolveUploadPath("a/b.txt", root, 512);
    assert(r.ok);
    assert(r.relative_canonical == "a/b.txt");
    assert(r.final_basename == "b.txt");
    assert(!r.path_hash_hex.empty());
    std::filesystem::remove_all(root);
}

void test_reject_empty_path() {
    auto root = make_tmp_root("empty");
    auto r = actuator::upload::ValidateAndResolveUploadPath("", root, 512);
    assert(!r.ok);
    assert(r.code == "INVALID_REQUEST");
    std::filesystem::remove_all(root);
}

void test_reject_absolute_path() {
    auto root = make_tmp_root("abs");
    auto r = actuator::upload::ValidateAndResolveUploadPath("/etc/passwd", root, 512);
    assert(!r.ok);
    std::filesystem::remove_all(root);
}

void test_reject_dotdot_component() {
    auto root = make_tmp_root("dotdot");
    auto r = actuator::upload::ValidateAndResolveUploadPath("a/../b", root, 512);
    assert(!r.ok);
    auto r2 = actuator::upload::ValidateAndResolveUploadPath("..", root, 512);
    assert(!r2.ok);
    std::filesystem::remove_all(root);
}

void test_reject_dot_component() {
    auto root = make_tmp_root("dot");
    auto r = actuator::upload::ValidateAndResolveUploadPath("./a", root, 512);
    assert(!r.ok);
    std::filesystem::remove_all(root);
}

void test_reject_nul_control_backslash() {
    auto root = make_tmp_root("nul");
    std::string bad1 = std::string("a/") + std::string("\x00", 1) + "b";
    auto r1 = actuator::upload::ValidateAndResolveUploadPath(bad1, root, 512);
    assert(!r1.ok);
    auto r2 = actuator::upload::ValidateAndResolveUploadPath("a/\x01b", root, 512);
    assert(!r2.ok);
    auto r3 = actuator::upload::ValidateAndResolveUploadPath("a\\b", root, 512);
    assert(!r3.ok);
    std::filesystem::remove_all(root);
}

void test_reject_overlong_path() {
    auto root = make_tmp_root("long");
    std::string longp(513, 'a');
    auto r = actuator::upload::ValidateAndResolveUploadPath(longp, root, 512);
    assert(!r.ok);
    std::filesystem::remove_all(root);
}

void test_path_hash_stable_no_raw_leak() {
    auto root = make_tmp_root("hash");
    std::filesystem::create_directories(root / "d");
    auto r = actuator::upload::ValidateAndResolveUploadPath("d/f.txt", root, 512);
    assert(r.ok);
    assert(r.path_hash_hex.size() == 64);
    assert(r.path_hash_hex != "d/f.txt");
    auto r2 = actuator::upload::ValidateAndResolveUploadPath("d/f.txt", root, 512);
    assert(r2.path_hash_hex == r.path_hash_hex);
    std::filesystem::remove_all(root);
}

void test_reject_symlink_escape_parent() {
    auto root = make_tmp_root("symparent");
    auto outside = std::filesystem::path("/tmp/opencode/upload_outside_" + std::to_string(::getpid()));
    std::filesystem::remove_all(outside);
    std::filesystem::create_directories(outside);
    std::filesystem::create_directory_symlink(outside, root / "link");
    auto r = actuator::upload::ValidateAndResolveUploadPath("link/evil.txt", root, 512);
    assert(!r.ok);
    std::filesystem::remove_all(root);
    std::filesystem::remove_all(outside);
}

void test_reject_symlink_target() {
    auto root = make_tmp_root("symtarget");
    auto outside = std::filesystem::path("/tmp/opencode/upload_outside_target_" + std::to_string(::getpid()));
    std::filesystem::remove_all(outside);
    std::filesystem::create_directories(outside);
    { std::ofstream(outside / "real.txt") << "x"; }
    std::filesystem::create_directories(root / "d");
    std::filesystem::create_directory_symlink(outside, root / "d/linkdir"); // not final file symlink case
    std::filesystem::create_symlink(outside / "real.txt", root / "d/file.txt");
    auto r = actuator::upload::ValidateAndResolveUploadPath("d/file.txt", root, 512);
    assert(!r.ok);
    std::filesystem::remove_all(root);
    std::filesystem::remove_all(outside);
}

void test_reject_missing_parent() {
    auto root = make_tmp_root("missing");
    auto r = actuator::upload::ValidateAndResolveUploadPath("nope/file.txt", root, 512);
    assert(!r.ok);
    assert(r.code == "NOT_FOUND");
    std::filesystem::remove_all(root);
}

void test_upload_id_validation() {
    assert(actuator::upload::IsValidUploadId("up-1_ok:2", 128));
    assert(!actuator::upload::IsValidUploadId("", 128));
    assert(!actuator::upload::IsValidUploadId("bad/id", 128));
    assert(!actuator::upload::IsValidUploadId("bad id", 128));
    std::string longid(129, 'a');
    assert(!actuator::upload::IsValidUploadId(longid, 128));
}

}  // namespace

int main() {
    test_accept_simple_relative_path();
    test_reject_empty_path();
    test_reject_absolute_path();
    test_reject_dotdot_component();
    test_reject_dot_component();
    test_reject_nul_control_backslash();
    test_reject_overlong_path();
    test_path_hash_stable_no_raw_leak();
    test_reject_symlink_escape_parent();
    test_reject_symlink_target();
    test_reject_missing_parent();
    test_upload_id_validation();
    return 0;
}
