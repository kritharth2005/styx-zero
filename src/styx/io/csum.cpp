#include "styx/io/csum.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"
#include "styx/io/csum_impl.hpp"
#include "styx/io/short_copy.hpp"

#include <cstring>
#include <span>

namespace styx::io {
namespace {

CsumPartial scalar_partial(std::span<u8 const> data, CsumPartial seed) noexcept
{
    return detail::fold64(detail::scalar_sum_from(data, 0, seed));
}

CsumPartial scalar_copy(std::span<u8> dst, std::span<u8 const> src, CsumPartial seed) noexcept
{
    STYX_ASSERT(dst.size() == src.size());
    // Copy in cache-sized pieces and sum each one while it is hot, so the
    // source is read from memory once.
    constexpr usize piece = 256;
    u64 acc = seed;
    usize at = 0;
    // Whole pieces with a constant length, then the rest through
    // short_copy: a variable length below 256 is what GCC 13 expands to
    // `rep movsq` (short_copy.hpp).
    for (; src.size() - at >= piece; at += piece) {
        std::memcpy(dst.subspan(at, piece).data(), src.subspan(at, piece).data(), piece);
        // Every piece but the last has even length, so chaining holds.
        acc = detail::scalar_sum_from(src.subspan(at, piece), 0, acc);
    }
    if (at < src.size()) {
        detail::short_copy(dst.subspan(at), src.subspan(at));
        acc = detail::scalar_sum_from(src.subspan(at), 0, acc);
    }
    return detail::fold64(acc);
}

} // namespace

CsumKernels csum_scalar() noexcept
{
    return {.partial = &scalar_partial, .copy = &scalar_copy, .name = "scalar"};
}

CsumKernels select_csum() noexcept
{
    CsumKernels const avx2 = csum_avx2();
    return avx2.partial != nullptr ? avx2 : csum_scalar();
}

} // namespace styx::io
