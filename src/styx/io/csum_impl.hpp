#pragma once

// Shared pieces of the checksum kernels (csum.cpp, csum_avx2.cpp). Not part
// of the public interface.

#include "styx/core/types.hpp"
#include "styx/io/csum.hpp"

#include <array>
#include <cstring>
#include <span>

namespace styx::io::detail {

// A 64-bit sum of 32-bit words folded to 32 bits with end-around carry.
// x ≡ result (mod 2^32 - 1), and 0xFFFF divides 2^32 - 1, so the 16-bit
// fold is unchanged.
[[nodiscard]] constexpr CsumPartial fold64(u64 x) noexcept
{
    constexpr u64 low32 = 0xFFFF'FFFFU;
    constexpr unsigned half = 32;
    x = (x & low32) + (x >> half);
    x = (x & low32) + (x >> half);
    return static_cast<CsumPartial>(x);
}

// One 32-bit word from 1 to 4 bytes, zero-padded after them, as a 4-byte
// load of the padded bytes would read it. Zero padding after the data is
// what RFC 1071 does with an odd final byte.
[[nodiscard]] inline u64 tail_word(std::span<u8 const> bytes) noexcept
{
    std::array<u8, 4> padded{};
    std::memcpy(padded.data(), bytes.data(), bytes.size());
    u32 w = 0;
    std::memcpy(&w, padded.data(), sizeof w);
    return w;
}

[[nodiscard]] inline u64 load32(std::span<u8 const> bytes, usize at) noexcept
{
    u32 w = 0;
    std::memcpy(&w, bytes.subspan(at, sizeof w).data(), sizeof w);
    return w;
}

// Scalar sum of every byte from `at` on, added to `acc`. Used by the scalar
// kernel and for the AVX2 kernel's tail.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): an offset and a sum, named at each call
[[nodiscard]] inline u64 scalar_sum_from(std::span<u8 const> data, usize at, u64 acc) noexcept
{
    constexpr usize word = 4;
    constexpr usize block = 4 * word;
    // Four independent accumulators so the adds do not form one chain.
    u64 a0 = acc;
    u64 a1 = 0;
    u64 a2 = 0;
    u64 a3 = 0;
    usize const n = data.size();
    for (; n - at >= block; at += block) {
        a0 += load32(data, at);
        a1 += load32(data, at + word);
        a2 += load32(data, at + (2 * word));
        a3 += load32(data, at + (3 * word));
    }
    for (; n - at >= word; at += word) {
        a0 += load32(data, at);
    }
    if (at < n) {
        a1 += tail_word(data.subspan(at));
    }
    return a0 + a1 + a2 + a3;
}

} // namespace styx::io::detail
