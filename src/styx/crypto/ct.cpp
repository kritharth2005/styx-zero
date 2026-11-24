#include "styx/crypto/ct.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"

#include <span>

namespace styx::crypto {

bool ct_equal(std::span<u8 const> a, std::span<u8 const> b) noexcept
{
    STYX_ASSERT(a.size() == b.size());
    u8 diff = 0;
    for (usize i = 0; i < a.size(); ++i) {
        diff |= static_cast<u8>(a[i] ^ b[i]);
        // An empty asm that claims to read and write `diff`: the compiler
        // can no longer prove that later iterations cannot change the
        // outcome, so it cannot turn the loop into an early-exit compare.
        __asm__ volatile("" : "+r"(diff));
    }
    return diff == 0;
}

} // namespace styx::crypto
