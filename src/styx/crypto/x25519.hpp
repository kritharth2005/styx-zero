#pragma once

// DH (feature 1 §2.1): X25519 (RFC 7748). HACL*'s EverCrypt uses the
// BMI2/ADX assembly when the CPU has both, else portable code (decision
// 0001). Scalars are clamped inside X25519, so any 32 bytes are a valid
// private key.

#include "styx/core/types.hpp"
#include "styx/crypto/error.hpp"
#include "styx/crypto/secret.hpp"

#include <array>
#include <expected>
#include <span>

namespace styx::crypto {

inline constexpr usize x25519_key_size = 32;
using X25519PublicKey = std::array<u8, x25519_key_size>;

[[nodiscard]] X25519PublicKey x25519_public_key(SecretKey32 const& private_key) noexcept;

// shared = X25519(private_key, public_key). A result of 32 zero bytes (a
// low-order public key) is an error; `shared` is then all zero.
[[nodiscard]] std::expected<void, CryptoError>
x25519_dh(SecretKey32& shared, SecretKey32 const& private_key,
          std::span<u8 const, x25519_key_size> public_key) noexcept;

} // namespace styx::crypto
