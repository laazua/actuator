#include "certs/cert_generator.hpp"

#include <arpa/inet.h>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <ctime>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace actuator::certs {
namespace {

struct BioDeleter {
    void operator()(BIO* p) const {
        if (p != nullptr) BIO_free(p);
    }
};
struct X509Deleter {
    void operator()(X509* p) const {
        if (p != nullptr) X509_free(p);
    }
};
struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* p) const {
        if (p != nullptr) EVP_PKEY_free(p);
    }
};
struct EvpPkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* p) const {
        if (p != nullptr) EVP_PKEY_CTX_free(p);
    }
};
struct X509ExtDeleter {
    void operator()(X509_EXTENSION* p) const {
        if (p != nullptr) X509_EXTENSION_free(p);
    }
};
struct Asn1IntDeleter {
    void operator()(ASN1_INTEGER* p) const {
        if (p != nullptr) ASN1_INTEGER_free(p);
    }
};

using BioPtr = std::unique_ptr<BIO, BioDeleter>;
using X509Ptr = std::unique_ptr<X509, X509Deleter>;
using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;
using X509ExtPtr = std::unique_ptr<X509_EXTENSION, X509ExtDeleter>;
using Asn1IntPtr = std::unique_ptr<ASN1_INTEGER, Asn1IntDeleter>;

std::optional<CertError> fail(std::string field, std::string message) {
    return CertError{std::move(field), std::move(message)};
}

void ClearOpenSslErrors() {
    while (ERR_get_error() != 0) {
    }
}

bool IsValidUtf8(std::string_view s) {
    const auto* p = reinterpret_cast<const unsigned char*>(s.data());
    size_t i = 0;
    while (i < s.size()) {
        unsigned char c = p[i];
        size_t len = 0;
        if ((c & 0x80u) == 0x00u) {
            len = 1;
        } else if ((c & 0xE0u) == 0xC0u) {
            len = 2;
        } else if ((c & 0xF0u) == 0xE0u) {
            len = 3;
        } else if ((c & 0xF8u) == 0xF0u) {
            len = 4;
        } else {
            return false;
        }
        if (i + len > s.size()) return false;
        for (size_t j = 1; j < len; ++j) {
            if ((p[i + j] & 0xC0u) != 0x80u) return false;
        }
        // overlong/restricted checks (simple)
        if (len == 2 && c < 0xC2u) return false;
        if (len == 3) {
            unsigned char c1 = p[i + 1];
            if (c == 0xE0u && c1 < 0xA0u) return false;
            if (c == 0xEDu && c1 >= 0xA0u) return false;
        }
        if (len == 4) {
            unsigned char c1 = p[i + 1];
            if (c == 0xF0u && c1 < 0x90u) return false;
            if (c == 0xF4u && c1 > 0x8Fu) return false;
            if (c > 0xF4u) return false;
        }
        i += len;
    }
    return true;
}

bool IsCnAllowedChar(unsigned char c) {
    return std::isalnum(c) != 0 || c == ' ' || c == '.' || c == '-' || c == '_';
}

bool IsDnsAllowedChar(unsigned char c) {
    return std::isalnum(c) != 0 || c == '.' || c == '-';
}

std::string TrimAscii(std::string_view s) {
    size_t b = 0;
    while (b < s.size() && (s[b] == ' ' || s[b] == '\t')) ++b;
    size_t e = s.size();
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t')) --e;
    return std::string(s.substr(b, e - b));
}

std::string ToLowerAscii(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::optional<CertError> AddExt(X509* cert, X509* issuer_cert, int nid, const char* value) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer_cert, cert, nullptr, nullptr, 0);
    X509ExtPtr ext(X509V3_EXT_conf_nid(nullptr, &ctx, nid, value));
    if (!ext) {
        ClearOpenSslErrors();
        return fail("generate", "unable to create x509 extension");
    }
    if (X509_add_ext(cert, ext.get(), -1) != 1) {
        ClearOpenSslErrors();
        return fail("generate", "unable to add x509 extension");
    }
    return std::nullopt;
}

std::optional<CertError> SetSubjectCn(X509_NAME* name, const std::string& cn) {
    if (X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8,
                                   reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1, 0) != 1) {
        ClearOpenSslErrors();
        return fail("generate", "unable to set subject CN");
    }
    return std::nullopt;
}

std::optional<CertError> RandomSerial(ASN1_INTEGER* serial) {
    unsigned char buf[8] = {};
    if (RAND_bytes(buf, sizeof(buf)) != 1) {
        ClearOpenSslErrors();
        return fail("generate", "unable to generate serial number");
    }
    buf[0] &= 0x7Fu;  // positive
    bool all_zero = true;
    for (unsigned char b : buf) {
        if (b != 0) {
            all_zero = false;
            break;
        }
    }
    if (all_zero) buf[7] = 1;
    BIGNUM* bn = BN_bin2bn(buf, sizeof(buf), nullptr);
    if (bn == nullptr) {
        ClearOpenSslErrors();
        return fail("generate", "unable to generate serial number");
    }
    ASN1_INTEGER* res = BN_to_ASN1_INTEGER(bn, serial);
    BN_free(bn);
    if (res == nullptr) {
        ClearOpenSslErrors();
        return fail("generate", "unable to generate serial number");
    }
    return std::nullopt;
}

std::optional<CertError> GenerateRsaKey(int key_bits, EvpPkeyPtr& out) {
    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
    if (!ctx) {
        ClearOpenSslErrors();
        return fail("generate", "unable to create keygen context");
    }
    if (EVP_PKEY_keygen_init(ctx.get()) <= 0) {
        ClearOpenSslErrors();
        return fail("generate", "unable to init keygen");
    }
    if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), key_bits) <= 0) {
        ClearOpenSslErrors();
        return fail("generate", "unable to set rsa key bits");
    }
    EVP_PKEY* pkey_raw = nullptr;
    if (EVP_PKEY_keygen(ctx.get(), &pkey_raw) <= 0) {
        ClearOpenSslErrors();
        return fail("generate", "unable to generate rsa key");
    }
    out.reset(pkey_raw);
    return std::nullopt;
}

std::optional<CertError> PemFromX509(X509* cert, std::string& out) {
    BioPtr bio(BIO_new(BIO_s_mem()));
    if (!bio) {
        ClearOpenSslErrors();
        return fail("generate", "unable to allocate pem buffer");
    }
    if (PEM_write_bio_X509(bio.get(), cert) != 1) {
        ClearOpenSslErrors();
        return fail("generate", "unable to encode certificate pem");
    }
    char* data = nullptr;
    const long len = BIO_get_mem_data(bio.get(), &data);
    if (len <= 0 || data == nullptr) {
        return fail("generate", "unable to encode certificate pem");
    }
    out.assign(data, static_cast<size_t>(len));
    return std::nullopt;
}

std::optional<CertError> PemFromPrivateKey(EVP_PKEY* key, std::string& out) {
    BioPtr bio(BIO_new(BIO_s_mem()));
    if (!bio) {
        ClearOpenSslErrors();
        return fail("generate", "unable to allocate pem buffer");
    }
    if (PEM_write_bio_PrivateKey(bio.get(), key, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        ClearOpenSslErrors();
        return fail("generate", "unable to encode private key pem");
    }
    char* data = nullptr;
    const long len = BIO_get_mem_data(bio.get(), &data);
    if (len <= 0 || data == nullptr) {
        return fail("generate", "unable to encode private key pem");
    }
    out.assign(data, static_cast<size_t>(len));
    return std::nullopt;
}

std::optional<CertError> LoadCertPemFile(const std::filesystem::path& path, const std::string& field, X509Ptr& out) {
    BioPtr bio(BIO_new_file(path.c_str(), "r"));
    if (!bio) {
        ClearOpenSslErrors();
        return fail(field, "unable to read ca certificate");
    }
    X509* cert = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr);
    if (cert == nullptr) {
        ClearOpenSslErrors();
        return fail(field, "unable to parse ca certificate");
    }
    out.reset(cert);
    return std::nullopt;
}

std::optional<CertError> LoadKeyPemFile(const std::filesystem::path& path, const std::string& field, EvpPkeyPtr& out) {
    BioPtr bio(BIO_new_file(path.c_str(), "r"));
    if (!bio) {
        ClearOpenSslErrors();
        return fail(field, "unable to read ca private key");
    }
    EVP_PKEY* key = PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr);
    if (key == nullptr) {
        ClearOpenSslErrors();
        return fail(field, "unable to parse ca private key");
    }
    out.reset(key);
    return std::nullopt;
}

bool IsCaCert(X509* cert) {
    const uint32_t flags = X509_get_extension_flags(cert);
    return (flags & EXFLAG_CA) != 0;
}

std::optional<CertError> ValidateCaCert(X509* cert, EVP_PKEY* key) {
    if (X509_check_private_key(cert, key) != 1) {
        ClearOpenSslErrors();
        return fail("ca_key", "ca certificate/key mismatch");
    }
    if (!IsCaCert(cert)) {
        return fail("ca", "ca certificate is not a CA");
    }
    const ASN1_TIME* not_before = X509_get0_notBefore(cert);
    const ASN1_TIME* not_after = X509_get0_notAfter(cert);
    if (not_before == nullptr || not_after == nullptr) {
        return fail("ca", "ca certificate is invalid");
    }
    const int nb_cmp = X509_cmp_current_time(not_before);
    if (nb_cmp > 0) {
        return fail("ca", "ca certificate is not valid at current time");
    }
    const int na_cmp = X509_cmp_current_time(not_after);
    if (na_cmp < 0) {
        return fail("ca", "ca certificate is not valid at current time");
    }
    return std::nullopt;
}

std::string BuildSanValue(const std::vector<SanEntry>& sans) {
    std::string out;
    for (size_t i = 0; i < sans.size(); ++i) {
        if (i > 0) out += ",";
        out += (sans[i].type == SanType::Dns ? "DNS:" : "IP:");
        out += sans[i].value;
    }
    return out;
}

std::optional<CertError> BuildCertificate(const std::string& subject_cn, X509* issuer_cert, EVP_PKEY* issuer_key,
                                          EVP_PKEY* subject_key, int days, bool is_ca,
                                          const std::vector<SanEntry>* sans, bool server_eku, bool client_eku,
                                          X509Ptr& out_cert) {
    X509Ptr cert(X509_new());
    if (!cert) {
        ClearOpenSslErrors();
        return fail("generate", "unable to create certificate");
    }
    if (X509_set_version(cert.get(), 2) != 1) {
        ClearOpenSslErrors();
        return fail("generate", "unable to set certificate version");
    }

    Asn1IntPtr serial(ASN1_INTEGER_new());
    if (!serial) {
        ClearOpenSslErrors();
        return fail("generate", "unable to allocate serial number");
    }
    if (auto err = RandomSerial(serial.get())) return err;
    if (X509_set_serialNumber(cert.get(), serial.get()) != 1) {
        ClearOpenSslErrors();
        return fail("generate", "unable to set serial number");
    }

    if (X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0) == nullptr ||
        X509_gmtime_adj(X509_getm_notAfter(cert.get()), static_cast<long>(days) * 24L * 3600L) == nullptr) {
        ClearOpenSslErrors();
        return fail("generate", "unable to set certificate validity");
    }

    if (X509_set_pubkey(cert.get(), subject_key) != 1) {
        ClearOpenSslErrors();
        return fail("generate", "unable to set certificate public key");
    }

    X509_NAME* subject = X509_get_subject_name(cert.get());
    if (subject == nullptr) {
        return fail("generate", "unable to get subject name");
    }
    if (auto err = SetSubjectCn(subject, subject_cn)) return err;

    // For self-signed certs, issuer_cert is nullptr; issuer is self.
    X509* issuer_for_ext = (issuer_cert != nullptr) ? issuer_cert : cert.get();
    X509_NAME* issuer_name = X509_get_subject_name(issuer_for_ext);
    if (issuer_name == nullptr) {
        return fail("generate", "unable to get issuer name");
    }
    if (X509_set_issuer_name(cert.get(), issuer_name) != 1) {
        ClearOpenSslErrors();
        return fail("generate", "unable to set issuer name");
    }

    if (auto err = AddExt(cert.get(), issuer_for_ext, NID_basic_constraints,
                          is_ca ? "critical,CA:TRUE" : "critical,CA:FALSE"))
        return err;

    if (is_ca) {
        if (auto err = AddExt(cert.get(), issuer_for_ext, NID_key_usage, "critical,keyCertSign,cRLSign"))
            return err;
    } else {
        const char* ku = "critical,digitalSignature";
        if (server_eku) ku = "critical,digitalSignature,keyEncipherment";
        if (auto err = AddExt(cert.get(), issuer_for_ext, NID_key_usage, ku)) return err;
    }

    if (server_eku) {
        if (auto err = AddExt(cert.get(), issuer_for_ext, NID_ext_key_usage, "serverAuth")) return err;
    }
    if (client_eku) {
        if (auto err = AddExt(cert.get(), issuer_for_ext, NID_ext_key_usage, "clientAuth")) return err;
    }

    if (sans != nullptr && !sans->empty()) {
        const std::string san_value = BuildSanValue(*sans);
        if (auto err = AddExt(cert.get(), issuer_for_ext, NID_subject_alt_name, san_value.c_str()))
            return err;
    }

    if (auto err = AddExt(cert.get(), issuer_for_ext, NID_subject_key_identifier, "hash")) return err;
    if (auto err = AddExt(cert.get(), issuer_for_ext, NID_authority_key_identifier,
                          is_ca ? "keyid:always" : "keyid"))
        return err;

    if (X509_sign(cert.get(), issuer_key, EVP_sha256()) == 0) {
        ClearOpenSslErrors();
        return fail("generate", "unable to sign certificate");
    }

    out_cert = std::move(cert);
    return std::nullopt;
}

}  // namespace

std::optional<CertError> ParseServerSanList(const std::string& csv, std::vector<SanEntry>& out) {
    out.clear();
    if (csv.empty()) {
        return fail("server_san", "--server-san is required");
    }

    size_t start = 0;
    bool any = false;
    while (start <= csv.size()) {
        const size_t comma = csv.find(',', start);
        const std::string_view part =
            (comma == std::string::npos) ? std::string_view(csv).substr(start)
                                         : std::string_view(csv).substr(start, comma - start);
        std::string item = TrimAscii(part);
        if (item.empty()) {
            return fail("server_san", "invalid --server-san: empty entry");
        }
        any = true;

        const size_t colon = item.find(':');
        if (colon == std::string::npos || colon == 0 || colon + 1 >= item.size()) {
            return fail("server_san", "invalid --server-san: expected DNS:<name> or IP:<addr>");
        }
        std::string prefix = ToLowerAscii(item.substr(0, colon));
        std::string value = TrimAscii(item.substr(colon + 1));
        if (value.empty()) {
            return fail("server_san", "invalid --server-san: empty value");
        }

        SanEntry entry;
        if (prefix == "dns") {
            if (value.size() > 253) {
                return fail("server_san", "invalid --server-san: dns name too long");
            }
            for (unsigned char c : value) {
                if (c == 0 || c == '\n' || c == '\r' || std::iscntrl(c) || !IsDnsAllowedChar(c)) {
                    return fail("server_san", "invalid --server-san: invalid dns character");
                }
            }
            size_t ls = 0;
            while (ls <= value.size()) {
                const size_t dot = value.find('.', ls);
                const size_t le = (dot == std::string::npos) ? value.size() : dot;
                if (le <= ls) {
                    return fail("server_san", "invalid --server-san: invalid dns label");
                }
                if (value[ls] == '-' || value[le - 1] == '-') {
                    return fail("server_san", "invalid --server-san: invalid dns label");
                }
                if (dot == std::string::npos) break;
                ls = dot + 1;
                if (ls == value.size()) {
                    return fail("server_san", "invalid --server-san: invalid dns label");
                }
            }
            entry.type = SanType::Dns;
            entry.value = value;
        } else if (prefix == "ip") {
            unsigned char buf[16] = {};
            if (inet_pton(AF_INET, value.c_str(), buf) != 1 && inet_pton(AF_INET6, value.c_str(), buf) != 1) {
                return fail("server_san", "invalid --server-san: invalid ip address");
            }
            entry.type = SanType::Ip;
            entry.value = value;
        } else {
            return fail("server_san", "invalid --server-san: expected DNS:<name> or IP:<addr>");
        }

        for (const auto& existing : out) {
            if (existing.type == entry.type && existing.value == entry.value) {
                return fail("server_san", "invalid --server-san: duplicate entry");
            }
        }
        out.push_back(std::move(entry));

        if (comma == std::string::npos) break;
        start = comma + 1;
        if (start == csv.size()) {
            return fail("server_san", "invalid --server-san: empty entry");
        }
    }

    if (!any || out.empty()) {
        return fail("server_san", "--server-san is required");
    }
    return std::nullopt;
}

std::optional<CertError> ValidateCn(const std::string& cn, const std::string& field) {
    if (cn.empty()) return fail(field, "value is required");
    if (cn.size() > 64) return fail(field, "value is too long");
    for (unsigned char c : cn) {
        if (c == 0 || c == '\n' || c == '\r' || std::iscntrl(c)) {
            return fail(field, "value contains invalid control character");
        }
        if (!IsCnAllowedChar(c)) {
            return fail(field, "value contains invalid character");
        }
    }
    if (!IsValidUtf8(cn)) {
        return fail(field, "value is not valid utf-8");
    }
    return std::nullopt;
}

std::optional<CertError> ValidateDays(int days) {
    if (days < 1 || days > 36500) {
        return fail("days", "--days must be in [1,36500]");
    }
    return std::nullopt;
}

std::optional<CertError> ValidateKeyBits(int key_bits) {
    if (key_bits != 2048 && key_bits != 3072 && key_bits != 4096) {
        return fail("key_bits", "--key-bits must be one of 2048,3072,4096");
    }
    return std::nullopt;
}

std::string DeriveServerCn(const std::vector<SanEntry>& sans) {
    for (const auto& san : sans) {
        if (san.type == SanType::Dns) return san.value;
    }
    for (const auto& san : sans) {
        if (san.type == SanType::Ip) return san.value;
    }
    return "actuator-server";
}

std::optional<CertError> VerifyCertKeyMatchPem(const std::string& cert_pem, const std::string& key_pem) {
    BioPtr cb(BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size())));
    BioPtr kb(BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size())));
    if (!cb || !kb) return fail("generate", "unable to verify certificate/key pair");
    X509Ptr cert(PEM_read_bio_X509(cb.get(), nullptr, nullptr, nullptr));
    EvpPkeyPtr key(PEM_read_bio_PrivateKey(kb.get(), nullptr, nullptr, nullptr));
    if (!cert || !key) {
        ClearOpenSslErrors();
        return fail("generate", "unable to verify certificate/key pair");
    }
    if (X509_check_private_key(cert.get(), key.get()) != 1) {
        ClearOpenSslErrors();
        return fail("generate", "certificate/key mismatch");
    }
    return std::nullopt;
}

std::optional<CertError> VerifyCertSignedByCaPem(const std::string& cert_pem, const std::string& ca_cert_pem) {
    BioPtr cb(BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size())));
    BioPtr ab(BIO_new_mem_buf(ca_cert_pem.data(), static_cast<int>(ca_cert_pem.size())));
    if (!cb || !ab) return fail("generate", "unable to verify certificate chain");
    X509Ptr cert(PEM_read_bio_X509(cb.get(), nullptr, nullptr, nullptr));
    X509Ptr ca(PEM_read_bio_X509(ab.get(), nullptr, nullptr, nullptr));
    if (!cert || !ca) {
        ClearOpenSslErrors();
        return fail("generate", "unable to verify certificate chain");
    }
    EvpPkeyPtr ca_pub(X509_get_pubkey(ca.get()));
    if (!ca_pub) {
        ClearOpenSslErrors();
        return fail("generate", "unable to verify certificate chain");
    }
    if (X509_verify(cert.get(), ca_pub.get()) != 1) {
        ClearOpenSslErrors();
        return fail("generate", "certificate not signed by ca");
    }
    return std::nullopt;
}

std::optional<CertError> GenerateAll(const CertGenerateOptions& opt, GeneratedAll& out) {
    if (opt.server_sans.empty()) return fail("server_san", "--server-san is required");
    if (auto err = ValidateDays(opt.days)) return err;
    if (auto err = ValidateKeyBits(opt.key_bits)) return err;
    if (auto err = ValidateCn(opt.ca_cn, "ca_cn")) return err;
    std::string server_cn = opt.server_cn.empty() ? DeriveServerCn(opt.server_sans) : opt.server_cn;
    if (auto err = ValidateCn(server_cn, "server_cn")) return err;
    if (auto err = ValidateCn(opt.client_cn, "client_cn")) return err;

    EvpPkeyPtr ca_key;
    if (auto err = GenerateRsaKey(opt.key_bits, ca_key)) return err;
    X509Ptr ca_cert;
    if (auto err = BuildCertificate(opt.ca_cn, nullptr, ca_key.get(), ca_key.get(), opt.days, true, nullptr, false, false, ca_cert))
        return err;

    EvpPkeyPtr server_key;
    if (auto err = GenerateRsaKey(opt.key_bits, server_key)) return err;
    X509Ptr server_cert;
    if (auto err = BuildCertificate(server_cn, ca_cert.get(), ca_key.get(), server_key.get(), opt.days, false, &opt.server_sans, true, false, server_cert))
        return err;

    EvpPkeyPtr client_key;
    if (auto err = GenerateRsaKey(opt.key_bits, client_key)) return err;
    X509Ptr client_cert;
    if (auto err = BuildCertificate(opt.client_cn, ca_cert.get(), ca_key.get(), client_key.get(), opt.days, false, nullptr, false, true, client_cert))
        return err;

    GeneratedAll result;
    if (auto err = PemFromX509(ca_cert.get(), result.ca.cert_pem)) return err;
    if (auto err = PemFromPrivateKey(ca_key.get(), result.ca.key_pem)) return err;
    if (auto err = PemFromX509(server_cert.get(), result.server.cert_pem)) return err;
    if (auto err = PemFromPrivateKey(server_key.get(), result.server.key_pem)) return err;
    if (auto err = PemFromX509(client_cert.get(), result.client.cert_pem)) return err;
    if (auto err = PemFromPrivateKey(client_key.get(), result.client.key_pem)) return err;

    // Self-checks before publish
    if (auto err = VerifyCertKeyMatchPem(result.ca.cert_pem, result.ca.key_pem)) return err;
    if (auto err = VerifyCertKeyMatchPem(result.server.cert_pem, result.server.key_pem)) return err;
    if (auto err = VerifyCertKeyMatchPem(result.client.cert_pem, result.client.key_pem)) return err;
    if (auto err = VerifyCertSignedByCaPem(result.server.cert_pem, result.ca.cert_pem)) return err;
    if (auto err = VerifyCertSignedByCaPem(result.client.cert_pem, result.ca.cert_pem)) return err;

    out = std::move(result);
    return std::nullopt;
}

std::optional<CertError> GenerateServerFromCa(const CertServerOptions& opt, GeneratedPem& out) {
    if (opt.ca_cert.empty()) return fail("ca", "--ca is required");
    if (opt.ca_key.empty()) return fail("ca_key", "--ca-key is required");
    if (opt.out_dir.empty()) return fail("out_dir", "--out-dir is required");
    if (opt.server_sans.empty()) return fail("server_san", "--server-san is required");
    if (auto err = ValidateDays(opt.days)) return err;
    if (auto err = ValidateKeyBits(opt.key_bits)) return err;

    std::string server_cn = opt.server_cn.empty() ? DeriveServerCn(opt.server_sans) : opt.server_cn;
    if (auto err = ValidateCn(server_cn, "server_cn")) return err;

    X509Ptr ca_cert;
    if (auto err = LoadCertPemFile(opt.ca_cert, "ca", ca_cert)) return err;
    EvpPkeyPtr ca_key;
    if (auto err = LoadKeyPemFile(opt.ca_key, "ca_key", ca_key)) return err;
    if (auto err = ValidateCaCert(ca_cert.get(), ca_key.get())) return err;

    EvpPkeyPtr server_key;
    if (auto err = GenerateRsaKey(opt.key_bits, server_key)) return err;
    X509Ptr server_cert;
    if (auto err = BuildCertificate(server_cn, ca_cert.get(), ca_key.get(), server_key.get(), opt.days, false, &opt.server_sans, true, false, server_cert))
        return err;

    GeneratedPem result;
    if (auto err = PemFromX509(server_cert.get(), result.cert_pem)) return err;
    if (auto err = PemFromPrivateKey(server_key.get(), result.key_pem)) return err;
    if (auto err = VerifyCertKeyMatchPem(result.cert_pem, result.key_pem)) return err;

    // Verify signed by provided CA
    std::string ca_pem;
    if (auto err = PemFromX509(ca_cert.get(), ca_pem)) return err;
    if (auto err = VerifyCertSignedByCaPem(result.cert_pem, ca_pem)) return err;

    out = std::move(result);
    return std::nullopt;
}

}  // namespace actuator::certs
