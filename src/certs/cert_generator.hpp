#pragma once

#include "certs/cert_errors.hpp"

#include <filesystem>
#include <openssl/x509.h>
#include <openssl/evp.h>

#include <optional>
#include <string>
#include <vector>

namespace actuator::certs {

enum class SanType {
    Dns,
    Ip,
};

struct SanEntry {
    SanType type = SanType::Dns;
    std::string value;
};

struct CertGenerateOptions {
    std::filesystem::path dir = "./certs";
    std::vector<SanEntry> server_sans;
    std::string ca_cn = "actuator-ca";
    std::string server_cn;
    std::string client_cn = "actuator-client";
    int days = 3650;
    int key_bits = 2048;
    bool force = false;
};

struct CertServerOptions {
    std::filesystem::path ca_cert;
    std::filesystem::path ca_key;
    std::filesystem::path out_dir;
    std::vector<SanEntry> server_sans;
    std::string server_cn;
    int days = 3650;
    int key_bits = 2048;
    bool force = false;
};

struct GeneratedPem {
    std::string cert_pem;
    std::string key_pem;
};

struct GeneratedAll {
    GeneratedPem ca;
    GeneratedPem server;
    GeneratedPem client;
};

[[nodiscard]] std::optional<CertError> ParseServerSanList(const std::string& csv, std::vector<SanEntry>& out);
[[nodiscard]] std::optional<CertError> ValidateCn(const std::string& cn, const std::string& field);
[[nodiscard]] std::optional<CertError> ValidateDays(int days);
[[nodiscard]] std::optional<CertError> ValidateKeyBits(int key_bits);
[[nodiscard]] std::string DeriveServerCn(const std::vector<SanEntry>& sans);

[[nodiscard]] std::optional<CertError> GenerateAll(const CertGenerateOptions& opt, GeneratedAll& out);
[[nodiscard]] std::optional<CertError> GenerateServerFromCa(const CertServerOptions& opt, GeneratedPem& out);

// Exposed for tests/self-checks.
[[nodiscard]] std::optional<CertError> VerifyCertKeyMatchPem(const std::string& cert_pem, const std::string& key_pem);
[[nodiscard]] std::optional<CertError> VerifyCertSignedByCaPem(const std::string& cert_pem, const std::string& ca_cert_pem);

}  // namespace actuator::certs
