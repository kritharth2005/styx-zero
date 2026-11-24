#pragma once

// XAEAD (feature 1 §2.1): XChaCha20-Poly1305, draft-irtf-cfrg-xchacha-03.
// HACL* has no XChaCha20, so it is HChaCha20 (written here) composed with
// HACL*'s ChaCha20-Poly1305 (K2, decision 0008):
//
//   subkey = HChaCha20(key, nonce[0:16])
//   XAEAD  = ChaCha20-Poly1305(subkey, 4 zero bytes ‖ nonce[16:24])
//
// Used only for cookie replies (§1.4), never on the data path. In place,
// like aead.hpp.

#include "styx/core/types.hpp"
#include "styx/crypto/aead.hpp"
#include "styx/crypto/error.hpp"
#include "styx/crypto/secret.hpp"

#include <expected>
#include <span>

namespace styx::crypto {

inline constexpr usize xaead_nonce_size = 24;

void hchacha20(SecretKey32& subkey, SecretKey32 const& key,
               std::span<u8 const, 16> nonce) noexcept;

void xaead_encrypt(SecretKey32 const& key, std::span<u8 const, xaead_nonce_size> nonce,
                   std::span<u8 const> ad, std::span<u8> data,
                   std::span<u8, aead_tag_size> tag) noexcept;

[[nodiscard]] std::expected<void, CryptoError>
xaead_decrypt(SecretKey32 const& key, std::span<u8 const, xaead_nonce_size> nonce,
              std::span<u8 const> ad, std::span<u8> data,
              std::span<u8 const, aead_tag_size> tag) noexcept;

} // namespace styx::crypto
