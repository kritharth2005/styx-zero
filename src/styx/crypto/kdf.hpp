#pragma once

// KDF_n (feature 1 §2.1):
//   τ0 = HMAC(key, input); τ1 = HMAC(τ0, 0x01); τi = HMAC(τ0, τ(i−1) ‖ i)
// returning τ1..τn. The first output may alias `key` (the handshake writes
// the new chaining key over the old one); `input` must not alias an output.
// Intermediate values are zeroized before returning.

#include "styx/core/types.hpp"
#include "styx/crypto/secret.hpp"

#include <span>

namespace styx::crypto {

void kdf1(SecretKey32& t1, std::span<u8 const, 32> key, std::span<u8 const> input) noexcept;

void kdf2(SecretKey32& t1, SecretKey32& t2, std::span<u8 const, 32> key,
          std::span<u8 const> input) noexcept;

void kdf3(SecretKey32& t1, SecretKey32& t2, SecretKey32& t3, std::span<u8 const, 32> key,
          std::span<u8 const> input) noexcept;

} // namespace styx::crypto
