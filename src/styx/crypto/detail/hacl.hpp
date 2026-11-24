#pragma once

// Glue for calling HACL*'s C API from the wrappers. Internal to
// styx/crypto.

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"

#include <limits>
#include <span>

namespace styx::crypto::detail {

// HACL* takes `uint8_t*` for inputs it only reads. Its verified signatures
// guarantee it does not write through them, so casting away const is
// sound.
// An empty span's data() may be null. HACL* passes its input pointers to
// memcpy and pointer arithmetic even at length 0, both undefined for a
// null pointer in C (found by UBSan), so empty inputs get a valid pointer
// that is never read.
inline constexpr u8 empty_input = 0;

template <typename T>
[[nodiscard]] u8* in(std::span<T const> s) noexcept
{
    static_assert(sizeof(T) == 1);
    auto const* p = s.empty() ? &empty_input : reinterpret_cast<u8 const*>(s.data());
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast): see above.
    return const_cast<u8*>(p);
}

template <typename T, usize N>
[[nodiscard]] u8* in(std::span<T const, N> s) noexcept
{
    return in(std::span<T const>{s});
}

// HACL* lengths are uint32_t. Every caller in this feature passes at most
// a few kilobytes; a longer buffer would be a caller bug.
[[nodiscard]] inline u32 len32(usize n) noexcept
{
    STYX_ASSERT(n <= std::numeric_limits<u32>::max());
    return static_cast<u32>(n);
}

} // namespace styx::crypto::detail
