#pragma once

#include <cstdio>

namespace actuator::certs {

// Handles `actuator certs ...` subcommands.
// Returns process exit code (0 success, non-zero failure).
int RunCertsCli(int argc, char* argv[], std::FILE* out, std::FILE* err);

}  // namespace actuator::certs
