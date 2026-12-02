#pragma once

#include <cstddef>

namespace actuator::protocol {

inline constexpr int kProtocolVersion = 1;
inline constexpr size_t kMaxIdBytes = 128;
inline constexpr size_t kMaxTypeBytes = 128;
inline constexpr size_t kMaxJsonDepth = 32;
inline constexpr size_t kMaxObjectMembers = 256;
inline constexpr size_t kMaxArrayElements = 256;
inline constexpr size_t kMaxTotalNodes = 4096;

struct ProtocolLimits {
    size_t max_id_bytes = kMaxIdBytes;
    size_t max_type_bytes = kMaxTypeBytes;
    size_t max_depth = kMaxJsonDepth;
    size_t max_object_members = kMaxObjectMembers;
    size_t max_array_elements = kMaxArrayElements;
    size_t max_total_nodes = kMaxTotalNodes;
};

}  // namespace actuator::protocol
