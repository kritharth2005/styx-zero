#pragma once

// Feature 4 §5: the Internet checksum (RFC 1071) and a fused copy and
// checksum, scalar and AVX2.
//
// Byte order. Sums are taken over the data as loaded in the host's byte
// order, as Linux's csum_partial does. The one's-complement sum does not
// depend on byte order except for a final swap (RFC 1071 §2(B)), so a
// folded result stored back with memcpy is the right checksum in network
// order on any host. Seeds (a pseudo-header sum, an earlier part) must be
// in the same representation: build them with csum_partial over the bytes
// as they sit in the packet.
//
// Chaining. A sum over several pieces equals the sum over their
// concatenation when every piece but the last has even length. Odd pieces
// in the middle are the caller's to avoid (headers are always even).
//
// No function here makes a system call or allocates.

#include "styx/core/types.hpp"

#include <span>

namespace styx::io {

// A partial sum: 32 bits, not yet folded to 16. Add partial sums with
// csum_add; finish one with csum_fold.
using CsumPartial = u32;

// a + b in one's-complement arithmetic, still 32 bits wide.
[[nodiscard]] constexpr CsumPartial csum_add(CsumPartial a, CsumPartial b) noexcept
{
    u32 const s = a + b;
    return s + (s < a ? 1U : 0U);
}

// Folds a partial sum to 16 bits and complements it: the value to store in
// a checksum field (host order as loaded, see above).
[[nodiscard]] constexpr u16 csum_fold(CsumPartial sum) noexcept
{
    constexpr u32 low16 = 0xFFFFU;
    u32 s = (sum & low16) + (sum >> 16U);
    s = (s & low16) + (s >> 16U);
    return static_cast<u16>(~s & low16);
}

// The two kernels one implementation provides. A worker picks one set at
// startup (select_csum) and keeps it; nothing dispatches per call.
struct CsumKernels {
    // Sum of `data`, added to `seed`.
    CsumPartial (*partial)(std::span<u8 const> data, CsumPartial seed) noexcept = nullptr;
    // Copies src to dst (same length, may not overlap) and returns the sum
    // of the bytes copied, added to `seed`. One pass over the source.
    CsumPartial (*copy)(std::span<u8> dst, std::span<u8 const> src,
                        CsumPartial seed) noexcept = nullptr;
    char const* name = "";
};

// Portable 64-bit-accumulator version; every target has it.
[[nodiscard]] CsumKernels csum_scalar() noexcept;

// The AVX2 version, or a null kernel set when this build has none (not
// x86-64) or this CPU lacks AVX2.
[[nodiscard]] CsumKernels csum_avx2() noexcept;

// The fastest set this CPU runs: AVX2 when available, else scalar.
[[nodiscard]] CsumKernels select_csum() noexcept;

} // namespace styx::io
