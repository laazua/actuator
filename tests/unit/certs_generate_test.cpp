#include "certs/certs_cli.hpp"
#include "certs/cert_files.hpp"
#include "certs/cert_generator.hpp"

#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <sys/stat.h>
#include <unistd.h>

#include <cassert>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

namespace {

using actuator::certs::CertGenerateOptions;
using actuator::certs::CertServerOptions;
using actuator::certs::GeneratedAll;
using actuator::certs::GeneratedPem;
using actuator::certs::SanEntry;
using actuator::certs::SanType;

struct TmpDir {
    std::filesystem::path p;
    explicit TmpDir(const std::string& name) {
        p = std::filesystem::temp_directory_path() /
            ("actuator_certs_" + name + "_" + std::to_string(::getpid()));
        std::filesystem::remove_all(p);
        std::filesystem::create_directories(p);
    }
    ~TmpDir() {
        std::error_code ec;
        std::filesystem::remove_all(p, ec);
    }
};

std::string read_file(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary);
    assert(in.good());
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

bool file_exists(const std::filesystem::path& p) {
    std::error_code ec;
    return std::filesystem::exists(p, ec);
}

mode_t file_mode(const std::filesystem::path& p) {
    struct stat st {};
    int rc = ::stat(p.c_str(), &st);
    assert(rc == 0);
    return st.st_mode & 0777;
}

X509* load_cert(const std::filesystem::path& p) {
    FILE* f = std::fopen(p.c_str(), "r");
    assert(f != nullptr);
    X509* c = PEM_read_X509(f, nullptr, nullptr, nullptr);
    std::fclose(f);
    assert(c != nullptr);
    return c;
}

EVP_PKEY* load_key(const std::filesystem::path& p) {
    FILE* f = std::fopen(p.c_str(), "r");
    assert(f != nullptr);
    EVP_PKEY* k = PEM_read_PrivateKey(f, nullptr, nullptr, nullptr);
    std::fclose(f);
    assert(k != nullptr);
    return k;
}

bool cert_has_san(X509* cert, const std::string& needle) {
    auto* names = static_cast<GENERAL_NAMES*>(X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr));
    if (names == nullptr) return false;
    bool found = false;
    for (int i = 0; i < sk_GENERAL_NAME_num(names); ++i) {
        GENERAL_NAME* gn = sk_GENERAL_NAME_value(names, i);
        if (gn->type == GEN_DNS) {
            ASN1_STRING* s = gn->d.dNSName;
            std::string v(reinterpret_cast<const char*>(ASN1_STRING_get0_data(s)),
                          static_cast<size_t>(ASN1_STRING_length(s)));
            if ("DNS:" + v == needle) found = true;
        } else if (gn->type == GEN_IPADD) {
            ASN1_OCTET_STRING* ip = gn->d.iPAddress;
            if (ASN1_STRING_length(ip) == 4) {
                char buf[64];
                const unsigned char* b = ASN1_STRING_get0_data(ip);
                std::snprintf(buf, sizeof(buf), "IP:%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
                if (needle == buf) found = true;
            }
        }
    }
    GENERAL_NAMES_free(names);
    return found;
}

bool cert_has_eku(X509* cert, int nid) {
    auto* eku = static_cast<EXTENDED_KEY_USAGE*>(X509_get_ext_d2i(cert, NID_ext_key_usage, nullptr, nullptr));
    if (eku == nullptr) return false;
    bool found = false;
    for (int i = 0; i < sk_ASN1_OBJECT_num(eku); ++i) {
        ASN1_OBJECT* obj = sk_ASN1_OBJECT_value(eku, i);
        if (OBJ_obj2nid(obj) == nid) found = true;
    }
    EXTENDED_KEY_USAGE_free(eku);
    return found;
}

void test_parse_server_san_dns_ip_ok() {
    std::vector<SanEntry> sans;
    auto err = actuator::certs::ParseServerSanList("DNS:node1,IP:10.0.0.1", sans);
    assert(!err.has_value());
    assert(sans.size() == 2);
    assert(sans[0].type == SanType::Dns && sans[0].value == "node1");
    assert(sans[1].type == SanType::Ip && sans[1].value == "10.0.0.1");
}

void test_parse_server_san_rejects_invalid() {
    std::vector<SanEntry> sans;
    assert(actuator::certs::ParseServerSanList("", sans).has_value());
    assert(actuator::certs::ParseServerSanList("DNS:node1,,IP:1.2.3.4", sans).has_value());
    assert(actuator::certs::ParseServerSanList("URI:http://x", sans).has_value());
    assert(actuator::certs::ParseServerSanList("IP:999.1.2.3", sans).has_value());
    assert(actuator::certs::ParseServerSanList("DNS:", sans).has_value());
    assert(actuator::certs::ParseServerSanList("DNS:node1,DNS:node1", sans).has_value());
}

void test_parse_cn_rejects_invalid() {
    assert(actuator::certs::ValidateCn("", "ca_cn").has_value());
    assert(actuator::certs::ValidateCn("bad\ncn", "ca_cn").has_value());
    std::string long_cn(65, 'a');
    assert(actuator::certs::ValidateCn(long_cn, "ca_cn").has_value());
    assert(!actuator::certs::ValidateCn("actuator-ca", "ca_cn").has_value());
}

void test_generate_all_creates_six_files() {
    TmpDir td("gen6");
    CertGenerateOptions opt;
    opt.dir = td.p / "out";
    opt.server_sans = {{SanType::Dns, "node1"}};
    GeneratedAll all;
    auto err = actuator::certs::GenerateAll(opt, all);
    assert(!err.has_value());
    // publish via files
    auto files = std::vector<actuator::certs::FileToWrite>{
        {opt.dir / "ca.crt", all.ca.cert_pem, false},
        {opt.dir / "server.crt", all.server.cert_pem, false},
        {opt.dir / "client.crt", all.client.cert_pem, false},
        {opt.dir / "ca.key", all.ca.key_pem, true},
        {opt.dir / "server.key", all.server.key_pem, true},
        {opt.dir / "client.key", all.client.key_pem, true},
    };
    assert(!actuator::certs::EnsureDirectory(opt.dir).has_value());
    assert(!actuator::certs::PublishFilesAtomically(files).has_value());
    for (const auto& n : {"ca.crt","ca.key","server.crt","server.key","client.crt","client.key"}) {
        assert(file_exists(opt.dir / n));
        assert(!read_file(opt.dir / n).empty());
    }
}

void test_generate_all_default_no_overwrite() {
    TmpDir td("noov");
    std::filesystem::path dir = td.p / "out";
    std::filesystem::create_directories(dir);
    std::filesystem::path existing = dir / "ca.crt";
    {
        std::ofstream f(existing);
        f << "original";
    }
    std::vector<actuator::certs::FileToWrite> targets = {
        {dir / "ca.crt", "x", false},       {dir / "server.crt", "x", false},
        {dir / "client.crt", "x", false},   {dir / "ca.key", "x", true},
        {dir / "server.key", "x", true},    {dir / "client.key", "x", true},
    };
    auto err = actuator::certs::CheckTargetsNotExist(targets);
    assert(err.has_value());
    assert(read_file(existing) == "original");
}

void test_generated_key_permissions_0600() {
    TmpDir td("perm");
    CertGenerateOptions opt;
    opt.dir = td.p / "out";
    opt.server_sans = {{SanType::Dns, "node1"}};
    GeneratedAll all;
    assert(!actuator::certs::GenerateAll(opt, all).has_value());
    auto files = std::vector<actuator::certs::FileToWrite>{
        {opt.dir / "ca.crt", all.ca.cert_pem, false},
        {opt.dir / "server.crt", all.server.cert_pem, false},
        {opt.dir / "client.crt", all.client.cert_pem, false},
        {opt.dir / "ca.key", all.ca.key_pem, true},
        {opt.dir / "server.key", all.server.key_pem, true},
        {opt.dir / "client.key", all.client.key_pem, true},
    };
    assert(!actuator::certs::EnsureDirectory(opt.dir).has_value());
    assert(!actuator::certs::PublishFilesAtomically(files).has_value());
    assert(file_mode(opt.dir / "ca.key") == 0600);
    assert(file_mode(opt.dir / "server.key") == 0600);
    assert(file_mode(opt.dir / "client.key") == 0600);
}

void test_generate_server_from_ca_creates_two_files() {
    TmpDir td("srv");
    CertGenerateOptions gen;
    gen.dir = td.p / "base";
    gen.server_sans = {{SanType::Dns, "node1"}, {SanType::Ip, "127.0.0.1"}};
    GeneratedAll all;
    assert(!actuator::certs::GenerateAll(gen, all).has_value());
    std::filesystem::create_directories(gen.dir);
    {
        std::ofstream(gen.dir / "ca.crt") << all.ca.cert_pem;
        std::ofstream(gen.dir / "ca.key") << all.ca.key_pem;
    }

    CertServerOptions opt;
    opt.ca_cert = gen.dir / "ca.crt";
    opt.ca_key = gen.dir / "ca.key";
    opt.out_dir = td.p / "node2";
    opt.server_sans = {{SanType::Dns, "node2"}, {SanType::Ip, "10.0.0.2"}};
    GeneratedPem server;
    auto err = actuator::certs::GenerateServerFromCa(opt, server);
    assert(!err.has_value());
    auto files = std::vector<actuator::certs::FileToWrite>{
        {opt.out_dir / "server.crt", server.cert_pem, false},
        {opt.out_dir / "server.key", server.key_pem, true},
    };
    assert(!actuator::certs::EnsureDirectory(opt.out_dir).has_value());
    assert(!actuator::certs::PublishFilesAtomically(files).has_value());
    assert(file_exists(opt.out_dir / "server.crt"));
    assert(file_exists(opt.out_dir / "server.key"));
    assert(file_mode(opt.out_dir / "server.key") == 0600);

    X509* c = load_cert(opt.out_dir / "server.crt");
    EVP_PKEY* k = load_key(opt.out_dir / "server.key");
    assert(X509_check_private_key(c, k) == 1);
    assert(cert_has_san(c, "DNS:node2"));
    assert(cert_has_san(c, "IP:10.0.0.2"));
    X509_free(c);
    EVP_PKEY_free(k);
}

void test_generate_server_rejects_ca_key_mismatch() {
    TmpDir td("mismatch");
    CertGenerateOptions a; a.dir = td.p / "a"; a.server_sans = {{SanType::Dns, "n1"}};
    CertGenerateOptions b; b.dir = td.p / "b"; b.server_sans = {{SanType::Dns, "n2"}};
    GeneratedAll ga, gb;
    assert(!actuator::certs::GenerateAll(a, ga).has_value());
    assert(!actuator::certs::GenerateAll(b, gb).has_value());
    std::filesystem::create_directories(td.p);
    std::filesystem::path ca = td.p / "ca.crt";
    std::filesystem::path cakey = td.p / "ca.key";
    { std::ofstream(ca) << ga.ca.cert_pem; }
    { std::ofstream(cakey) << gb.ca.key_pem; } // mismatch

    CertServerOptions opt;
    opt.ca_cert = ca; opt.ca_key = cakey; opt.out_dir = td.p / "out";
    opt.server_sans = {{SanType::Dns, "node2"}};
    GeneratedPem outp;
    auto err = actuator::certs::GenerateServerFromCa(opt, outp);
    assert(err.has_value());
    assert(err->field == "ca_key");
    assert(!file_exists(opt.out_dir / "server.crt"));
    assert(!file_exists(opt.out_dir / "server.key"));
}

void test_generate_server_rejects_non_ca_cert() {
    TmpDir td("nonca");
    CertGenerateOptions gen; gen.dir = td.p / "base"; gen.server_sans = {{SanType::Dns, "n1"}};
    GeneratedAll all;
    assert(!actuator::certs::GenerateAll(gen, all).has_value());
    std::filesystem::create_directories(td.p);
    // use server cert (CA:FALSE) as "CA"
    std::filesystem::path ca = td.p / "notca.crt";
    std::filesystem::path cakey = td.p / "notca.key";
    { std::ofstream(ca) << all.server.cert_pem; }
    { std::ofstream(cakey) << all.server.key_pem; }

    CertServerOptions opt;
    opt.ca_cert = ca; opt.ca_key = cakey; opt.out_dir = td.p / "out";
    opt.server_sans = {{SanType::Dns, "node2"}};
    GeneratedPem outp;
    auto err = actuator::certs::GenerateServerFromCa(opt, outp);
    assert(err.has_value());
    assert(err->field == "ca");
}

void test_cert_content_ca_server_client() {
    TmpDir td("content");
    CertGenerateOptions opt;
    opt.dir = td.p;
    opt.server_sans = {{SanType::Dns, "node1"}, {SanType::Ip, "127.0.0.1"}};
    GeneratedAll all;
    assert(!actuator::certs::GenerateAll(opt, all).has_value());

    auto files = std::vector<actuator::certs::FileToWrite>{
        {opt.dir / "ca.crt", all.ca.cert_pem, false},
        {opt.dir / "server.crt", all.server.cert_pem, false},
        {opt.dir / "client.crt", all.client.cert_pem, false},
        {opt.dir / "ca.key", all.ca.key_pem, true},
        {opt.dir / "server.key", all.server.key_pem, true},
        {opt.dir / "client.key", all.client.key_pem, true},
    };
    assert(!actuator::certs::PublishFilesAtomically(files).has_value());

    X509* ca = load_cert(opt.dir / "ca.crt");
    X509* srv = load_cert(opt.dir / "server.crt");
    X509* cli = load_cert(opt.dir / "client.crt");
    assert((X509_get_extension_flags(ca) & EXFLAG_CA) != 0);
    assert((X509_get_extension_flags(srv) & EXFLAG_CA) == 0);
    assert((X509_get_extension_flags(cli) & EXFLAG_CA) == 0);
    assert(cert_has_san(srv, "DNS:node1"));
    assert(cert_has_san(srv, "IP:127.0.0.1"));
    assert(cert_has_eku(srv, NID_server_auth));
    assert(cert_has_eku(cli, NID_client_auth));
    X509_free(ca); X509_free(srv); X509_free(cli);
}

void test_certs_cli_help_matrix() {
    char prog[] = "actuator"; char certs[] = "certs"; char gen[] = "generate"; char srv[] = "server";
    char help[] = "--help"; char h[] = "-h"; char helpw[] = "help";

    auto run = [&](std::vector<char*> av) -> int {
        return actuator::certs::RunCertsCli(static_cast<int>(av.size()), av.data(), stdout, stderr);
    };
    assert(run({prog, certs}) == 0);
    assert(run({prog, certs, help}) == 0);
    assert(run({prog, certs, h}) == 0);
    assert(run({prog, certs, helpw}) == 0);
    assert(run({prog, certs, gen, help}) == 0);
    assert(run({prog, certs, srv, help}) == 0);
}

void test_certs_cli_help_preempts_malformed_args() {
    char prog[] = "actuator"; char certs[] = "certs"; char gen[] = "generate"; char srv[] = "server";
    char help[] = "--help"; char days[] = "--days"; char force_bad[] = "--force=1";
    char unknown[] = "--unknown"; char ca[] = "--ca";

    auto run = [&](std::vector<char*> av) -> int {
        return actuator::certs::RunCertsCli(static_cast<int>(av.size()), av.data(), stdout, stderr);
    };
    // B1: --help has highest priority even with malformed/missing-value args.
    assert(run({prog, certs, gen, help, days}) == 0);
    assert(run({prog, certs, gen, force_bad, help}) == 0);
    assert(run({prog, certs, gen, unknown, help}) == 0);
    assert(run({prog, certs, srv, help, ca}) == 0);
    assert(run({prog, certs, srv, force_bad, help}) == 0);
    assert(run({prog, certs, srv, days, help}) == 0);
}

void test_certs_cli_unknown_subcommand() {
    char prog[] = "actuator"; char certs[] = "certs"; char bad[] = "unknown";
    char* av[] = {prog, certs, bad};
    int rc = actuator::certs::RunCertsCli(3, av, stdout, stderr);
    assert(rc != 0);
}

void test_certs_cli_missing_required_args() {
    char prog[] = "actuator"; char certs[] = "certs"; char gen[] = "generate";
    char* av1[] = {prog, certs, gen};
    assert(actuator::certs::RunCertsCli(3, av1, stdout, stderr) != 0);

    char srv[] = "server";
    char* av2[] = {prog, certs, srv};
    assert(actuator::certs::RunCertsCli(3, av2, stdout, stderr) != 0);
}

void test_certs_cli_generate_end_to_end() {
    TmpDir td("cli");
    std::string dir = (td.p / "out").string();
    char prog[] = "actuator"; char certs[] = "certs"; char gen[] = "generate";
    char dirf[] = "--dir"; char sanf[] = "--server-san"; char sanv[] = "DNS:node1,IP:127.0.0.1";
    std::vector<char*> av = {prog, certs, gen, dirf, const_cast<char*>(dir.c_str()), sanf, sanv};
    int rc = actuator::certs::RunCertsCli(static_cast<int>(av.size()), av.data(), stdout, stderr);
    assert(rc == 0);
    assert(file_exists(td.p / "out" / "ca.crt"));
    assert(file_exists(td.p / "out" / "server.key"));
    assert(file_mode(td.p / "out" / "server.key") == 0600);
}

void test_generate_server_rejects_bad_ca_file_no_target() {
    TmpDir td("badca");
    CertServerOptions opt;
    opt.ca_cert = td.p / "missing.crt";
    opt.ca_key = td.p / "missing.key";
    opt.out_dir = td.p / "out";
    opt.server_sans = {{SanType::Dns, "node2"}};
    GeneratedPem outp;
    auto err = actuator::certs::GenerateServerFromCa(opt, outp);
    assert(err.has_value());
    assert(!file_exists(opt.out_dir / "server.crt"));
    assert(!file_exists(opt.out_dir / "server.key"));
}

void test_errors_do_not_contain_key_material() {
    TmpDir td("nokey");
    CertGenerateOptions a; a.dir = td.p / "a"; a.server_sans = {{SanType::Dns, "n1"}};
    CertGenerateOptions b; b.dir = td.p / "b"; b.server_sans = {{SanType::Dns, "n2"}};
    GeneratedAll ga, gb;
    assert(!actuator::certs::GenerateAll(a, ga).has_value());
    assert(!actuator::certs::GenerateAll(b, gb).has_value());
    std::filesystem::path ca = td.p / "ca.crt";
    std::filesystem::path cakey = td.p / "ca.key";
    { std::ofstream(ca) << ga.ca.cert_pem; }
    { std::ofstream(cakey) << gb.ca.key_pem; }
    CertServerOptions opt; opt.ca_cert = ca; opt.ca_key = cakey; opt.out_dir = td.p / "out";
    opt.server_sans = {{SanType::Dns, "node2"}};
    GeneratedPem outp;
    auto err = actuator::certs::GenerateServerFromCa(opt, outp);
    assert(err.has_value());
    std::string msg = actuator::certs::FormatCertError(*err);
    assert(msg.find("BEGIN PRIVATE KEY") == std::string::npos);
    assert(msg.find("BEGIN CERTIFICATE") == std::string::npos);
}

void test_generate_all_force_overwrites_success_consistent() {
    TmpDir td("force");
    CertGenerateOptions opt;
    opt.dir = td.p / "out";
    opt.server_sans = {{SanType::Dns, "node1"}};
    GeneratedAll first;
    assert(!actuator::certs::GenerateAll(opt, first).has_value());
    auto files1 = std::vector<actuator::certs::FileToWrite>{
        {opt.dir / "ca.crt", first.ca.cert_pem, false},         {opt.dir / "server.crt", first.server.cert_pem, false},
        {opt.dir / "client.crt", first.client.cert_pem, false}, {opt.dir / "ca.key", first.ca.key_pem, true},
        {opt.dir / "server.key", first.server.key_pem, true},   {opt.dir / "client.key", first.client.key_pem, true},
    };
    assert(!actuator::certs::EnsureDirectory(opt.dir).has_value());
    assert(!actuator::certs::PublishFilesAtomically(files1).has_value());
    std::string old_ca = read_file(opt.dir / "ca.crt");

    GeneratedAll second;
    assert(!actuator::certs::GenerateAll(opt, second).has_value());
    auto files2 = std::vector<actuator::certs::FileToWrite>{
        {opt.dir / "ca.crt", second.ca.cert_pem, false},         {opt.dir / "server.crt", second.server.cert_pem, false},
        {opt.dir / "client.crt", second.client.cert_pem, false}, {opt.dir / "ca.key", second.ca.key_pem, true},
        {opt.dir / "server.key", second.server.key_pem, true},   {opt.dir / "client.key", second.client.key_pem, true},
    };
    assert(!actuator::certs::PublishFilesAtomically(files2).has_value());
    std::string new_ca = read_file(opt.dir / "ca.crt");
    assert(new_ca != old_ca);

    X509* ca = load_cert(opt.dir / "ca.crt");
    X509* srv = load_cert(opt.dir / "server.crt");
    X509* cli = load_cert(opt.dir / "client.crt");
    EVP_PKEY* cak = load_key(opt.dir / "ca.key");
    EVP_PKEY* sk = load_key(opt.dir / "server.key");
    EVP_PKEY* ck = load_key(opt.dir / "client.key");
    assert(X509_check_private_key(ca, cak) == 1);
    assert(X509_check_private_key(srv, sk) == 1);
    assert(X509_check_private_key(cli, ck) == 1);
    EVP_PKEY* capub = X509_get_pubkey(ca);
    assert(capub != nullptr);
    assert(X509_verify(srv, capub) == 1);
    assert(X509_verify(cli, capub) == 1);
    EVP_PKEY_free(capub);
    X509_free(ca); X509_free(srv); X509_free(cli);
    EVP_PKEY_free(cak); EVP_PKEY_free(sk); EVP_PKEY_free(ck);
}

void test_generate_server_default_no_overwrite() {
    TmpDir td("srv_noov");
    CertGenerateOptions gen; gen.dir = td.p / "base"; gen.server_sans = {{SanType::Dns, "n1"}};
    GeneratedAll all; assert(!actuator::certs::GenerateAll(gen, all).has_value());
    std::filesystem::create_directories(gen.dir);
    { std::ofstream(gen.dir / "ca.crt") << all.ca.cert_pem; }
    { std::ofstream(gen.dir / "ca.key") << all.ca.key_pem; }

    CertServerOptions opt; opt.ca_cert = gen.dir / "ca.crt"; opt.ca_key = gen.dir / "ca.key";
    opt.out_dir = td.p / "node2"; opt.server_sans = {{SanType::Dns, "node2"}};
    GeneratedPem first; assert(!actuator::certs::GenerateServerFromCa(opt, first).has_value());
    std::filesystem::create_directories(opt.out_dir);
    auto files = std::vector<actuator::certs::FileToWrite>{
        {opt.out_dir / "server.crt", first.cert_pem, false},
        {opt.out_dir / "server.key", first.key_pem, true},
    };
    assert(!actuator::certs::PublishFilesAtomically(files).has_value());
    std::string oldc = read_file(opt.out_dir / "server.crt");
    auto err = actuator::certs::CheckTargetsNotExist(files);
    assert(err.has_value());
    assert(read_file(opt.out_dir / "server.crt") == oldc);
}

void test_certs_cli_rejects_bad_days_keybits() {
    char prog[] = "actuator"; char certs[] = "certs"; char gen[] = "generate";
    char sanf[] = "--server-san"; char sanv[] = "DNS:n1";
    char daysf[] = "--days"; char daysv[] = "0";
    char bitsf[] = "--key-bits"; char bitsv[] = "1024";
    char dirf[] = "--dir"; char dirv[] = "/tmp/actuator_certs_bad";
    {
        std::vector<char*> av = {prog, certs, gen, dirf, dirv, sanf, sanv, daysf, daysv};
        assert(actuator::certs::RunCertsCli(static_cast<int>(av.size()), av.data(), stdout, stderr) != 0);
    }
    {
        std::vector<char*> av = {prog, certs, gen, dirf, dirv, sanf, sanv, bitsf, bitsv};
        assert(actuator::certs::RunCertsCli(static_cast<int>(av.size()), av.data(), stdout, stderr) != 0);
    }
}

void test_certs_cli_unknown_arg_and_missing_value() {
    char prog[] = "actuator"; char certs[] = "certs"; char gen[] = "generate";
    char bad[] = "--nope"; char sanf[] = "--server-san";
    {
        std::vector<char*> av = {prog, certs, gen, bad};
        assert(actuator::certs::RunCertsCli(static_cast<int>(av.size()), av.data(), stdout, stderr) != 0);
    }
    {
        std::vector<char*> av = {prog, certs, gen, sanf};
        assert(actuator::certs::RunCertsCli(static_cast<int>(av.size()), av.data(), stdout, stderr) != 0);
    }
}

}  // namespace

int main() {
    test_parse_server_san_dns_ip_ok();
    test_parse_server_san_rejects_invalid();
    test_parse_cn_rejects_invalid();
    test_generate_all_creates_six_files();
    test_generate_all_default_no_overwrite();
    test_generated_key_permissions_0600();
    test_generate_server_from_ca_creates_two_files();
    test_generate_server_rejects_ca_key_mismatch();
    test_generate_server_rejects_non_ca_cert();
    test_cert_content_ca_server_client();
    test_certs_cli_help_matrix();
    test_certs_cli_help_preempts_malformed_args();
    test_certs_cli_unknown_subcommand();
    test_certs_cli_missing_required_args();
    test_certs_cli_generate_end_to_end();
    test_generate_server_rejects_bad_ca_file_no_target();
    test_errors_do_not_contain_key_material();
    test_generate_all_force_overwrites_success_consistent();
    test_generate_server_default_no_overwrite();
    test_certs_cli_rejects_bad_days_keybits();
    test_certs_cli_unknown_arg_and_missing_value();
    std::fprintf(stderr, "certs_generate_test: OK\n");
    return 0;
}
