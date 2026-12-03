#include "common/sha256.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <string_view>

namespace actuator::common {
namespace {

constexpr std::array<uint32_t, 64> kK = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

inline uint32_t Ror(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }
inline uint32_t Ch(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (~x & z); }
inline uint32_t Maj(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (x & z) ^ (y & z); }
inline uint32_t Bs0(uint32_t x) { return Ror(x, 2) ^ Ror(x, 13) ^ Ror(x, 22); }
inline uint32_t Bs1(uint32_t x) { return Ror(x, 6) ^ Ror(x, 11) ^ Ror(x, 25); }
inline uint32_t Ss0(uint32_t x) { return Ror(x, 7) ^ Ror(x, 18) ^ (x >> 3); }
inline uint32_t Ss1(uint32_t x) { return Ror(x, 17) ^ Ror(x, 19) ^ (x >> 10); }

void Transform(std::array<uint32_t, 8>& h, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) | (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
               (static_cast<uint32_t>(block[i * 4 + 2]) << 8) | static_cast<uint32_t>(block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        w[i] = Ss1(w[i - 2]) + w[i - 7] + Ss0(w[i - 15]) + w[i - 16];
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
        const uint32_t t1 = hh + Bs1(e) + Ch(e, f, g) + kK[static_cast<size_t>(i)] + w[i];
        const uint32_t t2 = Bs0(a) + Maj(a, b, c);
        hh = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

Sha256Digest Sha256Bytes(const uint8_t* data, size_t len) {
    std::array<uint32_t, 8> h = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                                 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    uint8_t block[64];
    size_t buffer_len = 0;
    uint64_t bit_len = 0;

    auto process = [&](const uint8_t* p, size_t n) {
        bit_len += static_cast<uint64_t>(n) * 8u;
        while (n > 0) {
            const size_t to_copy = std::min(n, static_cast<size_t>(64 - buffer_len));
            std::memcpy(block + buffer_len, p, to_copy);
            buffer_len += to_copy;
            p += to_copy;
            n -= to_copy;
            if (buffer_len == 64) {
                Transform(h, block);
                buffer_len = 0;
            }
        }
    };

    process(data, len);

    uint8_t pad[64] = {};
    pad[0] = 0x80;
    if (buffer_len < 56) {
        process(pad, 56 - buffer_len);
    } else {
        process(pad, 64 - buffer_len);
        process(pad, 56);
    }
    uint8_t len_be[8];
    for (int i = 0; i < 8; ++i) {
        len_be[i] = static_cast<uint8_t>((bit_len >> (56 - i * 8)) & 0xffu);
    }
    process(len_be, 8);

    Sha256Digest out{};
    for (int i = 0; i < 8; ++i) {
        out[static_cast<size_t>(i * 4)] = static_cast<uint8_t>((h[static_cast<size_t>(i)] >> 24) & 0xffu);
        out[static_cast<size_t>(i * 4 + 1)] = static_cast<uint8_t>((h[static_cast<size_t>(i)] >> 16) & 0xffu);
        out[static_cast<size_t>(i * 4 + 2)] = static_cast<uint8_t>((h[static_cast<size_t>(i)] >> 8) & 0xffu);
        out[static_cast<size_t>(i * 4 + 3)] = static_cast<uint8_t>(h[static_cast<size_t>(i)] & 0xffu);
    }
    return out;
}

}  // namespace

Sha256Digest Sha256(std::string_view data) {
    return Sha256Bytes(reinterpret_cast<const uint8_t*>(data.data()), data.size());
}

Sha256Digest Sha256(const std::vector<std::byte>& data) {
    return Sha256Bytes(reinterpret_cast<const uint8_t*>(data.data()), data.size());
}

std::string ToHex(const Sha256Digest& digest) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(64);
    for (size_t i = 0; i < digest.size(); ++i) {
        out[i * 2] = kHex[(digest[i] >> 4) & 0x0Fu];
        out[i * 2 + 1] = kHex[digest[i] & 0x0Fu];
    }
    return out;
}

std::string Sha256Hex(std::string_view data) { return ToHex(Sha256(data)); }
std::string Sha256Hex(const std::vector<std::byte>& data) { return ToHex(Sha256(data)); }

}  // namespace actuator::common
