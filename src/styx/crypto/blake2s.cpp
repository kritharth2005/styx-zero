#include "styx/crypto/blake2s.hpp"

#include "styx/core/types.hpp"

#include "styx/core/assert.hpp"
#include "styx/crypto/detail/hacl.hpp"

#include <Hacl_HMAC.h>
#include <Hacl_Hash_Blake2s.h>
#include <span>

namespace styx::crypto {

using detail::in;
using detail::len32;

// The portable BLAKE2s: the handshake hashes a few hundred bytes per
// message, so the SIMD variant would not pay for its dispatch.

void hash(std::span<u8, hash_size> out, std::span<u8 const> input) noexcept
{
    Hacl_Hash_Blake2s_hash_with_key(out.data(), hash_size, in(input), len32(input.size()), nullptr,
                                    0);
}

void mac(std::span<u8, mac_size> out, std::span<u8 const> key, std::span<u8 const> input) noexcept
{
    STYX_ASSERT(!key.empty());
    STYX_ASSERT(key.size() <= mac_max_key_size);
    Hacl_Hash_Blake2s_hash_with_key(out.data(), mac_size, in(input), len32(input.size()), in(key),
                                    len32(key.size()));
}

void hmac(std::span<u8, hmac_size> out, std::span<u8 const> key, std::span<u8 const> input) noexcept
{
    // HACL*'s verified HMAC: fixed stack buffers, no allocation (decision 0010).
    Hacl_HMAC_compute_blake2s_32(out.data(), in(key), len32(key.size()), in(input),
                                 len32(input.size()));
}

} // namespace styx::crypto
