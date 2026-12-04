#pragma once

#include <string>

namespace actuator::certs {

struct CertError {
    std::string field;
    std::string message;
};

inline std::string FormatCertError(const CertError& err) {
    return "actuator: certs: " + err.field + ": " + err.message;
}

}  // namespace actuator::certs
