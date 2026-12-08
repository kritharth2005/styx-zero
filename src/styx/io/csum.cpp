#include "styx/io/csum.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"
#include "styx/io/csum_impl.hpp"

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
    for (usize at = 0; at < src.size(); at += piece) {
        usize const len = src.size() - at < piece ? src.size() - at : piece;
        std::memcpy(dst.subspan(at, len).data(), src.subspan(at, len).data(), len);
        // Every piece but the last has even length, so chaining holds.
        acc = detail::scalar_sum_from(src.subspan(at, len), 0, acc);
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
