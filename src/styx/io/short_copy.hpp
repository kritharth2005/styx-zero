#pragma once

// A copy of fewer than 256 bytes built from fixed-size moves.
//
// Why not std::memcpy: when the compiler can bound a variable length (a
// header length held in a u8, a piece of at most 256 bytes), GCC 13 with
// generic tuning expands memcpy inline as `rep movsq`, whose start-up cost
// (about 30 to 70 cycles on Alder Lake) was most of the segmenter's
// per-segment header work. GCC 14 and later, and Clang, do not. Fixed-size
// moves compile to plain vector loads and stores with every compiler.
// Measured in decision 0037.

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"

#include <cstring>
#include <span>

namespace styx::io::detail {

inline constexpr usize short_copy_max = 255;

// Copies src into dst[0, src.size()); src.size() <= short_copy_max.
inline void short_copy(std::span<u8> dst, std::span<u8 const> src) noexcept
{
    usize const n = src.size();
    STYX_ASSERT(n <= short_copy_max);
    STYX_ASSERT(dst.size() >= n);
    u8* d = dst.data();
    u8 const* s = src.data();
    usize i = 0;
    // One branch per power of two, no loop: nothing for the compiler to
    // turn back into a variable-length memcpy.
    constexpr usize c128 = 128;
    constexpr usize c64 = 64;
    constexpr usize c32 = 32;
    constexpr usize c16 = 16;
    constexpr usize c8 = 8;
    constexpr usize c4 = 4;
    constexpr usize c2 = 2;
    // NOLINTBEGIN(cppcoreguidelines-pro-bounds-pointer-arithmetic): bounded by n, asserted above
    if (n - i >= c128) {
        std::memcpy(d + i, s + i, c128);
        i += c128;
    }
    if (n - i >= c64) {
        std::memcpy(d + i, s + i, c64);
        i += c64;
    }
    if (n - i >= c32) {
        std::memcpy(d + i, s + i, c32);
        i += c32;
    }
    if (n - i >= c16) {
        std::memcpy(d + i, s + i, c16);
        i += c16;
    }
    if (n - i >= c8) {
        std::memcpy(d + i, s + i, c8);
        i += c8;
    }
    if (n - i >= c4) {
        std::memcpy(d + i, s + i, c4);
        i += c4;
    }
    if (n - i >= c2) {
        std::memcpy(d + i, s + i, c2);
        i += c2;
    }
    if (n - i >= 1) {
        d[i] = s[i];
    }
    // NOLINTEND(cppcoreguidelines-pro-bounds-pointer-arithmetic)
}

} // namespace styx::io::detail
