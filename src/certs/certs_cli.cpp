#include "certs/certs_cli.hpp"

#include "certs/cert_errors.hpp"
#include "certs/cert_files.hpp"
#include "certs/cert_generator.hpp"

#include <charconv>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace actuator::certs {
namespace {

constexpr int kExitOk = 0;
constexpr int kExitFail = 1;

void fputs_line(std::FILE* f, const std::string& s) {
    if (f == nullptr) return;
    std::fputs(s.c_str(), f);
    if (s.empty() || s.back() != '\n') std::fputc('\n', f);
}

int print_err(std::FILE* err, const CertError& e) {
    fputs_line(err, FormatCertError(e));
    return kExitFail;
}

std::string certs_help() {
    return
        "Usage: actuator certs <command> [options]\n"
        "Commands:\n"
        "  generate    Generate CA + server + client certificates\n"
        "  server      Generate a server certificate signed by an existing CA\n"
        "\n"
        "Run 'actuator certs <command> --help' for command-specific help.\n";
}

std::string generate_help() {
    return
        "Usage: actuator certs generate [options]\n"
        "  --dir <dir>            Output directory (default ./certs)\n"
        "  --server-san <csv>     Required. DNS:<name>,IP:<addr> entries\n"
        "  --ca-cn <cn>           CA common name (default actuator-ca)\n"
        "  --server-cn <cn>       Server common name (default: first DNS SAN or first IP SAN)\n"
        "  --client-cn <cn>       Client common name (default actuator-client)\n"
        "  --days <n>             Validity days in [1,36500] (default 3650)\n"
        "  --key-bits <n>         RSA key bits: 2048|3072|4096 (default 2048)\n"
        "  --force                Overwrite existing target files\n"
        "  --help, -h             Show this help\n";
}

std::string server_help() {
    return
        "Usage: actuator certs server [options]\n"
        "  --ca <path>            Required. CA certificate PEM\n"
        "  --ca-key <path>        Required. CA private key PEM\n"
        "  --out-dir <dir>        Required. Output directory for node certs\n"
        "  --server-san <csv>     Required. DNS:<name>,IP:<addr> entries\n"
        "  --server-cn <cn>       Server common name (default: first DNS SAN or first IP SAN)\n"
        "  --days <n>             Validity days in [1,36500] (default 3650)\n"
        "  --key-bits <n>         RSA key bits: 2048|3072|4096 (default 2048)\n"
        "  --force                Overwrite existing target files\n"
        "  --help, -h             Show this help\n";
}

bool is_help(std::string_view arg) {
    return arg == "--help" || arg == "-h";
}

std::optional<CertError> parse_int_strict(const std::string& s, int& out, const std::string& field) {
    if (s.empty()) return CertError{field, "missing value"};
    long long v = 0;
    const char* b = s.data();
    const char* e = s.data() + s.size();
    auto [ptr, ec] = std::from_chars(b, e, v);
    if (ec != std::errc{} || ptr != e) {
        return CertError{field, "invalid integer value"};
    }
    if (v < -2147483648LL || v > 2147483647LL) {
        return CertError{field, "integer value out of range"};
    }
    out = static_cast<int>(v);
    return std::nullopt;
}

struct ArgKV {
    std::string key;    // without leading --
    std::string value;
    bool has_value = false;
};

std::optional<CertError> parse_subcommand_args(int argc, char* argv[], int start_idx, std::vector<ArgKV>& out,
                                               bool& help) {
    out.clear();
    help = false;

    // B3: --help/-h has highest priority; if present, return help without failing on other arg issues.
    for (int i = start_idx; i < argc; ++i) {
        std::string_view arg(argv[i] ? argv[i] : "");
        if (is_help(arg)) {
            help = true;
            return std::nullopt;
        }
    }

    std::unordered_set<std::string> seen;
    for (int i = start_idx; i < argc; ++i) {
        std::string_view arg(argv[i] ? argv[i] : "");
        if (!arg.starts_with("--")) {
            return CertError{"arg", "unknown argument"};
        }
        std::string key;
        std::string value;
        bool has_value = false;
        const size_t eq = arg.find('=');
        if (eq != std::string_view::npos) {
            key = std::string(arg.substr(2, eq - 2));
            value = std::string(arg.substr(eq + 1));
            has_value = true;
        } else {
            key = std::string(arg.substr(2));
        }

        if (key.empty()) {
            return CertError{"arg", "unknown argument"};
        }

        // Flags with no value
        if (key == "force") {
            if (has_value) {
                return CertError{"force", "--force does not take a value"};
            }
            if (seen.count(key)) return CertError{"force", "duplicate argument: --force"};
            seen.insert(key);
            out.push_back({key, "", false});
            continue;
        }

        if (!has_value) {
            if (i + 1 < argc) {
                std::string_view next(argv[i + 1] ? argv[i + 1] : "");
                if (!next.starts_with("--")) {
                    value = std::string(next);
                    has_value = true;
                    ++i;
                }
            }
        }
        if (!has_value) {
            return CertError{key, "missing value for --" + key};
        }
        if (seen.count(key)) {
            return CertError{key, "duplicate argument: --" + key};
        }
        seen.insert(key);
        out.push_back({key, value, true});
    }
    return std::nullopt;
}

std::optional<CertError> apply_generate_args(const std::vector<ArgKV>& kvs, CertGenerateOptions& opt,
                                             bool& force_seen) {
    force_seen = false;
    for (const auto& kv : kvs) {
        if (kv.key == "dir") {
            opt.dir = kv.value;
        } else if (kv.key == "server-san") {
            std::vector<SanEntry> sans;
            if (auto err = ParseServerSanList(kv.value, sans)) return err;
            opt.server_sans = std::move(sans);
        } else if (kv.key == "ca-cn") {
            if (auto err = ValidateCn(kv.value, "ca_cn")) return err;
            opt.ca_cn = kv.value;
        } else if (kv.key == "server-cn") {
            if (auto err = ValidateCn(kv.value, "server_cn")) return err;
            opt.server_cn = kv.value;
        } else if (kv.key == "client-cn") {
            if (auto err = ValidateCn(kv.value, "client_cn")) return err;
            opt.client_cn = kv.value;
        } else if (kv.key == "days") {
            int days = 0;
            if (auto err = parse_int_strict(kv.value, days, "days")) return err;
            if (auto err = ValidateDays(days)) return err;
            opt.days = days;
        } else if (kv.key == "key-bits") {
            int bits = 0;
            if (auto err = parse_int_strict(kv.value, bits, "key_bits")) return err;
            if (auto err = ValidateKeyBits(bits)) return err;
            opt.key_bits = bits;
        } else if (kv.key == "force") {
            opt.force = true;
            force_seen = true;
        } else {
            return CertError{"arg", "unknown argument: --" + kv.key};
        }
    }
    return std::nullopt;
}

std::optional<CertError> apply_server_args(const std::vector<ArgKV>& kvs, CertServerOptions& opt) {
    for (const auto& kv : kvs) {
        if (kv.key == "ca") {
            if (kv.value.empty()) return CertError{"ca", "--ca is required"};
            opt.ca_cert = kv.value;
        } else if (kv.key == "ca-key") {
            if (kv.value.empty()) return CertError{"ca_key", "--ca-key is required"};
            opt.ca_key = kv.value;
        } else if (kv.key == "out-dir") {
            if (kv.value.empty()) return CertError{"out_dir", "--out-dir is required"};
            opt.out_dir = kv.value;
        } else if (kv.key == "server-san") {
            std::vector<SanEntry> sans;
            if (auto err = ParseServerSanList(kv.value, sans)) return err;
            opt.server_sans = std::move(sans);
        } else if (kv.key == "server-cn") {
            if (auto err = ValidateCn(kv.value, "server_cn")) return err;
            opt.server_cn = kv.value;
        } else if (kv.key == "days") {
            int days = 0;
            if (auto err = parse_int_strict(kv.value, days, "days")) return err;
            if (auto err = ValidateDays(days)) return err;
            opt.days = days;
        } else if (kv.key == "key-bits") {
            int bits = 0;
            if (auto err = parse_int_strict(kv.value, bits, "key_bits")) return err;
            if (auto err = ValidateKeyBits(bits)) return err;
            opt.key_bits = bits;
        } else if (kv.key == "force") {
            opt.force = true;
        } else {
            return CertError{"arg", "unknown argument: --" + kv.key};
        }
    }
    return std::nullopt;
}

std::vector<FileToWrite> make_generate_files(const std::filesystem::path& dir, const GeneratedAll& g) {
    return {
        {dir / "ca.crt", g.ca.cert_pem, false},
        {dir / "server.crt", g.server.cert_pem, false},
        {dir / "client.crt", g.client.cert_pem, false},
        {dir / "ca.key", g.ca.key_pem, true},
        {dir / "server.key", g.server.key_pem, true},
        {dir / "client.key", g.client.key_pem, true},
    };
}

std::vector<FileToWrite> make_server_files(const std::filesystem::path& dir, const GeneratedPem& g) {
    return {
        {dir / "server.crt", g.cert_pem, false},
        {dir / "server.key", g.key_pem, true},
    };
}

int cmd_generate(int argc, char* argv[], int start_idx, std::FILE* out, std::FILE* err) {
    std::vector<ArgKV> kvs;
    bool help = false;
    if (auto e = parse_subcommand_args(argc, argv, start_idx, kvs, help)) return print_err(err, *e);
    if (help) {
        fputs_line(out, generate_help());
        return kExitOk;
    }

    CertGenerateOptions opt;
    bool force_seen = false;
    if (auto e = apply_generate_args(kvs, opt, force_seen)) return print_err(err, *e);
    if (opt.server_sans.empty()) {
        return print_err(err, {"server_san", "--server-san is required"});
    }

    auto files = make_generate_files(opt.dir, GeneratedAll{});  // just for paths
    // rebuild paths with actual dir
    files = {
        {opt.dir / "ca.crt", "", false},     {opt.dir / "server.crt", "", false},
        {opt.dir / "client.crt", "", false}, {opt.dir / "ca.key", "", true},
        {opt.dir / "server.key", "", true},  {opt.dir / "client.key", "", true},
    };

    if (!opt.force) {
        if (auto e = CheckTargetsNotExist(files)) return print_err(err, *e);
    }

    GeneratedAll generated;
    if (auto e = GenerateAll(opt, generated)) return print_err(err, *e);

    files = make_generate_files(opt.dir, generated);
    if (auto e = EnsureDirectory(opt.dir)) return print_err(err, *e);
    if (auto e = PublishFilesAtomically(files)) return print_err(err, *e);

    std::string msg = "generated certs in " + opt.dir.string() + "\n";
    msg += "  ca.crt ca.key server.crt server.key client.crt client.key\n";
    fputs_line(out, msg);
    return kExitOk;
}

int cmd_server(int argc, char* argv[], int start_idx, std::FILE* out, std::FILE* err) {
    std::vector<ArgKV> kvs;
    bool help = false;
    if (auto e = parse_subcommand_args(argc, argv, start_idx, kvs, help)) return print_err(err, *e);
    if (help) {
        fputs_line(out, server_help());
        return kExitOk;
    }

    CertServerOptions opt;
    if (auto e = apply_server_args(kvs, opt)) return print_err(err, *e);
    if (opt.ca_cert.empty()) return print_err(err, {"ca", "--ca is required"});
    if (opt.ca_key.empty()) return print_err(err, {"ca_key", "--ca-key is required"});
    if (opt.out_dir.empty()) return print_err(err, {"out_dir", "--out-dir is required"});
    if (opt.server_sans.empty()) return print_err(err, {"server_san", "--server-san is required"});

    std::vector<FileToWrite> targets = {
        {opt.out_dir / "server.crt", "", false},
        {opt.out_dir / "server.key", "", true},
    };
    if (!opt.force) {
        if (auto e = CheckTargetsNotExist(targets)) return print_err(err, *e);
    }

    GeneratedPem generated;
    if (auto e = GenerateServerFromCa(opt, generated)) return print_err(err, *e);

    auto files = make_server_files(opt.out_dir, generated);
    if (auto e = EnsureDirectory(opt.out_dir)) return print_err(err, *e);
    if (auto e = PublishFilesAtomically(files)) return print_err(err, *e);

    std::string msg = "generated server cert in " + opt.out_dir.string() + "\n";
    msg += "  server.crt server.key\n";
    fputs_line(out, msg);
    return kExitOk;
}

}  // namespace

int RunCertsCli(int argc, char* argv[], std::FILE* out, std::FILE* err) {
    // argv[0]=actuator, argv[1]=certs, argv[2]=subcommand/--help
    if (argc < 3) {
        fputs_line(out, certs_help());
        return kExitOk;
    }

    std::string_view sub(argv[2] ? argv[2] : "");
    if (is_help(sub) || sub == "help") {
        fputs_line(out, certs_help());
        return kExitOk;
    }
    if (sub == "generate") {
        return cmd_generate(argc, argv, 3, out, err);
    }
    if (sub == "server") {
        return cmd_server(argc, argv, 3, out, err);
    }

    // Unknown subcommand. Check if --help was requested anywhere? B3 says --help priority for subcommand;
    // for unknown subcommand, return stable error.
    return print_err(err, {"subcommand", "unknown certs subcommand"});
}

}  // namespace actuator::certs
