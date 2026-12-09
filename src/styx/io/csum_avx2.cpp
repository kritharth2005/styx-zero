// Feature 4 §5: the AVX2 checksum kernels. Built on x86-64 only; the
// functions carry target("avx2") so the rest of the build stays baseline
// x86-64, and select_csum() only hands them out on a CPU that has AVX2.
//
// Each 32-byte load is split into its eight 32-bit words, widened into
// 64-bit lanes (the even words by a mask, the odd ones by a shift), and
// added to 64-bit accumulators, so no carry is ever lost. One 64-bit lane
// takes at most 2^32 - 1 per add; inputs here are at most 64 KiB, far from
// overflowing it.

#include "styx/io/csum.hpp"

#include "styx/core/types.hpp"

#if defined(__x86_64__)

#include "styx/core/assert.hpp"
#include "styx/io/csum_impl.hpp"
#include "styx/io/short_copy.hpp"

#include <immintrin.h>

#include <array>
#include <cstring>
#include <span>

// This file is the x86-64 AVX2 kernel; the portable one is csum.cpp.
// NOLINTBEGIN(portability-simd-intrinsics)
namespace styx::io {
namespace {

constexpr usize vec = 32;

#define STYX_AVX2 __attribute__((target("avx2"))) // NOLINT(cppcoreguidelines-macro-usage)

STYX_AVX2 inline __m256i load(std::span<u8 const> s, usize at) noexcept
{
    __m256i v;
    std::memcpy(&v, s.subspan(at, vec).data(), vec);
    return v;
}

STYX_AVX2 inline void store(std::span<u8> d, usize at, __m256i v) noexcept
{
    std::memcpy(d.subspan(at, vec).data(), &v, vec);
}

// Adds v's eight 32-bit words into two accumulators of four 64-bit lanes.
STYX_AVX2 inline void accumulate(__m256i v, __m256i& even, __m256i& odd) noexcept
{
    __m256i const low32 = _mm256_set1_epi64x(0xFFFF'FFFF);
    constexpr int half = 32;
    even = _mm256_add_epi64(even, _mm256_and_si256(v, low32));
    odd = _mm256_add_epi64(odd, _mm256_srli_epi64(v, half));
}

STYX_AVX2 inline u64 lanes(__m256i v) noexcept
{
    std::array<u64, 4> l{};
    std::memcpy(l.data(), &v, sizeof l);
    return l[0] + l[1] + l[2] + l[3];
}

// Sums src (and copies it to dst when `copy`) from 0 to the last whole
// 32-byte block; returns the 64-bit sum and sets `done` to the bytes
// covered. Two blocks per iteration, four accumulators.
template <bool copy>
STYX_AVX2 u64 blocks(std::span<u8> dst, std::span<u8 const> src, usize& done) noexcept
{
    __m256i e0 = _mm256_setzero_si256();
    __m256i o0 = _mm256_setzero_si256();
    __m256i e1 = _mm256_setzero_si256();
    __m256i o1 = _mm256_setzero_si256();
    usize const n = src.size();
    usize at = 0;
    for (; n - at >= 2 * vec; at += 2 * vec) {
        __m256i const a = load(src, at);
        __m256i const b = load(src, at + vec);
        if constexpr (copy) {
            store(dst, at, a);
            store(dst, at + vec, b);
        }
        accumulate(a, e0, o0);
        accumulate(b, e1, o1);
    }
    if (n - at >= vec) {
        __m256i const a = load(src, at);
        if constexpr (copy) {
            store(dst, at, a);
        }
        accumulate(a, e0, o0);
        at += vec;
    }
    done = at;
    return lanes(_mm256_add_epi64(_mm256_add_epi64(e0, o0), _mm256_add_epi64(e1, o1)));
}

STYX_AVX2 CsumPartial avx2_partial(std::span<u8 const> data, CsumPartial seed) noexcept
{
    usize done = 0;
    u64 const sum = blocks<false>({}, data, done);
    // `done` is a multiple of 32, so the tail's words line up.
    return detail::fold64(detail::scalar_sum_from(data, done, sum + seed));
}

STYX_AVX2 CsumPartial avx2_copy(std::span<u8> dst, std::span<u8 const> src,
                                CsumPartial seed) noexcept
{
    STYX_ASSERT(dst.size() == src.size());
    usize done = 0;
    u64 const sum = blocks<true>(dst, src, done);
    usize const rest = src.size() - done;
    if (rest != 0) {
        detail::short_copy(dst.subspan(done), src.subspan(done)); // rest < 32
    }
    return detail::fold64(detail::scalar_sum_from(src, done, sum + seed));
}

#undef STYX_AVX2

} // namespace

CsumKernels csum_avx2() noexcept
{
    if (!__builtin_cpu_supports("avx2")) {
        return {};
    }
    return {.partial = &avx2_partial, .copy = &avx2_copy, .name = "avx2"};
}

} // namespace styx::io

#else

namespace styx::io {

CsumKernels csum_avx2() noexcept
{
    return {};
}

} // namespace styx::io
// NOLINTEND(portability-simd-intrinsics)

#endif
