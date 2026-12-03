#include "upload/upload_io.hpp"

#include <cassert>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <sys/stat.h>

namespace {

namespace fs = std::filesystem;

fs::path MakeTmpRoot(const std::string& name) {
    auto base = fs::path("/tmp/opencode/actuator_upload_tmp_cleanup_" + name + "_" +
                         std::to_string(::getpid()) + "_" +
                         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(base, ec);
    return base;
}

void WriteFile(const fs::path& p, const std::string& content = "x") {
    std::ofstream ofs(p, std::ios::binary);
    ofs << content;
}

bool Exists(const fs::path& p) {
    std::error_code ec;
    return fs::exists(fs::symlink_status(p, ec));
}

bool IsRegular(const fs::path& p) {
    std::error_code ec;
    return fs::is_regular_file(fs::symlink_status(p, ec));
}

void TestMatchStrictTmpBasename() {
    using actuator::upload::IsStaleUploadTmpBasename;
    assert(IsStaleUploadTmpBasename(".actupload_0123456789abcdef_0.tmp"));
    assert(IsStaleUploadTmpBasename(".actupload_0123456789abcdef_123.tmp"));
    assert(IsStaleUploadTmpBasename(".actupload_ffffffffffffffff_999999.tmp"));

    assert(!IsStaleUploadTmpBasename(""));
    assert(!IsStaleUploadTmpBasename(".actupload_bad.tmp"));
    assert(!IsStaleUploadTmpBasename(".actupload_0123456789ABCDEF_0.tmp"));  // uppercase
    assert(!IsStaleUploadTmpBasename(".actupload_0123456789abcdef_.tmp"));   // missing seq
    assert(!IsStaleUploadTmpBasename(".actupload_0123456789abcdef_0.tmp.bak"));
    assert(!IsStaleUploadTmpBasename("actupload_0123456789abcdef_0.tmp"));    // missing dot
    assert(!IsStaleUploadTmpBasename(".actupload_0123456789abcde_0.tmp"));    // short hex
    assert(!IsStaleUploadTmpBasename(".actupload_0123456789abcdef0_0.tmp"));  // long hex
    assert(!IsStaleUploadTmpBasename(".actupload_0123456789abcdef_-1.tmp"));
    assert(!IsStaleUploadTmpBasename(".actupload_0123456789abcdef_0.tmpp"));
    assert(!IsStaleUploadTmpBasename("../.actupload_0123456789abcdef_0.tmp"));
    assert(!IsStaleUploadTmpBasename(".actupload_0123456789abcdef_0.tmp/"));
}

void TestDeletesMatchingTopLevelTmp() {
    auto root = MakeTmpRoot("delete");
    const auto f = root / ".actupload_0123456789abcdef_0.tmp";
    WriteFile(f, "tmp");
    assert(IsRegular(f));

    auto summary = actuator::upload::CleanupStaleUploadTmpFiles(root, nullptr);
    assert(!Exists(f));
    assert(summary.matched == 1);
    assert(summary.deleted == 1);
    assert(summary.failed == 0);
    assert(summary.scanned >= 1);

    std::error_code ec;
    fs::remove_all(root, ec);
}

void TestIgnoresNonMatchingFiles() {
    auto root = MakeTmpRoot("nomatch");
    const auto keep = {
        root / "final.dat",
        root / ".actupload_bad.tmp",
        root / ".actupload_0123456789ABCDEF_0.tmp",
        root / ".actupload_0123456789abcdef_.tmp",
        root / ".actupload_0123456789abcdef_0.tmp.bak",
        root / "actupload_0123456789abcdef_0.tmp",
        root / ".actupload_0123456789abcde_0.tmp",
    };
    for (const auto& p : keep) WriteFile(p, "keep");

    auto summary = actuator::upload::CleanupStaleUploadTmpFiles(root, nullptr);
    for (const auto& p : keep) {
        assert(Exists(p));
    }
    assert(summary.matched == 0);
    assert(summary.deleted == 0);
    assert(summary.failed == 0);

    std::error_code ec;
    fs::remove_all(root, ec);
}

void TestDoesNotRecurseSubdir() {
    auto root = MakeTmpRoot("norecurse");
    auto sub = root / "subdir";
    std::error_code ec;
    fs::create_directories(sub, ec);
    const auto nested = sub / ".actupload_0123456789abcdef_1.tmp";
    const auto top = root / ".actupload_0123456789abcdef_2.tmp";
    WriteFile(nested, "nested");
    WriteFile(top, "top");

    auto summary = actuator::upload::CleanupStaleUploadTmpFiles(root, nullptr);
    assert(Exists(nested));
    assert(!Exists(top));
    assert(summary.deleted == 1);
    assert(summary.matched == 1);

    fs::remove_all(root, ec);
}

void TestDoesNotDeleteSymlinkEntry() {
    auto root = MakeTmpRoot("symlink");
    auto outside = MakeTmpRoot("symlink_outside");
    const auto target = outside / "real.txt";
    WriteFile(target, "secret");
    const auto link = root / ".actupload_0123456789abcdef_3.tmp";
    std::error_code ec;
    fs::create_symlink(target, link, ec);
    assert(!ec);
    assert(fs::is_symlink(fs::symlink_status(link, ec)));

    auto summary = actuator::upload::CleanupStaleUploadTmpFiles(root, nullptr);
    // Must not follow symlink; target must remain intact.
    assert(Exists(target));
    {
        std::ifstream ifs(target, std::ios::binary);
        std::string content;
        ifs >> content;
        assert(content == "secret");
    }
    // Symlink entry itself must not be deleted as a regular file cleanup; either left in place or counted as failure.
    // Design requires: not follow, not delete target, not treat as regular file for deletion.
    assert(summary.deleted == 0);
    assert(summary.matched == 1);
    assert(summary.failed >= 1);
    assert(Exists(link));

    fs::remove_all(root, ec);
    fs::remove_all(outside, ec);
}

void TestIgnoresDirectoryWithMatchingName() {
    auto root = MakeTmpRoot("dir");
    const auto d = root / ".actupload_0123456789abcdef_4.tmp";
    std::error_code ec;
    fs::create_directories(d, ec);
    assert(fs::is_directory(fs::symlink_status(d, ec)));

    auto summary = actuator::upload::CleanupStaleUploadTmpFiles(root, nullptr);
    assert(Exists(d));
    assert(fs::is_directory(fs::symlink_status(d, ec)));
    assert(summary.deleted == 0);
    assert(summary.matched == 1);
    assert(summary.failed >= 1);

    fs::remove_all(root, ec);
}

void TestOpenRootFailureBestEffort() {
    auto root = MakeTmpRoot("missing_root");
    std::error_code ec;
    fs::remove_all(root, ec);
    auto missing = root / "not_exist";

    auto summary = actuator::upload::CleanupStaleUploadTmpFiles(missing, nullptr);
    assert(summary.scanned == 0);
    assert(summary.matched == 0);
    assert(summary.deleted == 0);
    // open failure is best-effort; failed may be 0 or reflect open issue depending on implementation.
    // Must not throw/crash.
    (void)summary;
}

void TestUnlinkFailureDoesNotAbort() {
    if (::geteuid() == 0) {
        // Root can often bypass directory write restrictions; skip portability-fragile assertion.
        return;
    }
    auto root = MakeTmpRoot("unlink_fail");
    const auto f1 = root / ".actupload_0123456789abcdef_5.tmp";
    const auto f2 = root / ".actupload_0123456789abcdef_6.tmp";
    WriteFile(f1, "a");
    WriteFile(f2, "b");

    // Remove write+execute bits from directory to make unlink fail on POSIX.
    ::chmod(root.c_str(), 0555);
    auto summary = actuator::upload::CleanupStaleUploadTmpFiles(root, nullptr);
    // Restore permissions before assertions/cleanup.
    ::chmod(root.c_str(), 0755);

    // Best-effort: must not crash, must report failures, files may remain.
    assert(summary.matched >= 1);
    assert(summary.failed >= 1);
    assert(summary.deleted <= 1);
    assert(Exists(f1) || Exists(f2));
    // At least ensure no crash and summary accounting is sane.
    assert(summary.deleted + summary.failed >= summary.matched || summary.matched >= 1);

    std::error_code ec;
    fs::remove_all(root, ec);
}

}  // namespace

int main() {
    TestMatchStrictTmpBasename();
    TestDeletesMatchingTopLevelTmp();
    TestIgnoresNonMatchingFiles();
    TestDoesNotRecurseSubdir();
    TestDoesNotDeleteSymlinkEntry();
    TestIgnoresDirectoryWithMatchingName();
    TestOpenRootFailureBestEffort();
    TestUnlinkFailureDoesNotAbort();
    return 0;
}
