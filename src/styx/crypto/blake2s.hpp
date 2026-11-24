#pragma once

// BLAKE2s-based primitives (feature 1 §2.1). MAC and HMAC are different
// constructions over the same hash; using one where the other belongs still
// yields a handshake that works against itself, and only the golden vectors
// catch it.
//
//   HASH(x)      BLAKE2s, 32-byte output
//   MAC(key, x)  keyed BLAKE2s, 16-byte output (key 1..32 bytes)
//   HMAC(key, x) RFC 2104 HMAC over BLAKE2s, 32-byte output (any key length)

#include "styx/core/types.hpp"

#include <span>

namespace styx::crypto {

inline constexpr usize hash_size = 32;
inline constexpr usize mac_size = 16;
inline constexpr usize mac_max_key_size = 32;
inline constexpr usize hmac_size = 32;

void hash(std::span<u8, hash_size> out, std::span<u8 const> in) noexcept;

void mac(std::span<u8, mac_size> out, std::span<u8 const> key, std::span<u8 const> in) noexcept;

void hmac(std::span<u8, hmac_size> out, std::span<u8 const> key, std::span<u8 const> in) noexcept;

} // namespace styx::crypto
