#pragma once

// AEAD (feature 1 §2.1): ChaCha20-Poly1305 (RFC 8439), nonce = 4 zero bytes
// ‖ counter as u64 little-endian. HACL*'s EverCrypt picks the AVX2, AVX or
// portable implementation at run time (decision 0001); the CPU features are
// detected once, before main, when this library is linked (aead.cpp).
// With AVX2, a one-pass composition of HACL*'s AVX2 ChaCha20 and Poly1305
// replaces EverCrypt's call (decision 0047); the output is the same.
//
// Both directions work in place: `data` holds the plaintext and receives
// the ciphertext, or the reverse. On a failed decryption `data` is left
// unchanged (§6.1: a forged packet must change nothing).
//
// One packet per call here. The batch API of §5 is built on this in M4.

#include "styx/core/types.hpp"
#include "styx/crypto/error.hpp"
#include "styx/crypto/secret.hpp"

#include <expected>
#include <span>

namespace styx::crypto {

inline constexpr usize aead_key_size = 32;
inline constexpr usize aead_tag_size = 16;
inline constexpr usize aead_nonce_size = 12;

void aead_encrypt(SecretKey32 const& key, u64 counter, std::span<u8 const> ad, std::span<u8> data,
                  std::span<u8, aead_tag_size> tag) noexcept;

[[nodiscard]] std::expected<void, CryptoError>
aead_decrypt(SecretKey32 const& key, u64 counter, std::span<u8 const> ad, std::span<u8> data,
             std::span<u8 const, aead_tag_size> tag) noexcept;

namespace detail {

// Raw 12-byte nonce, for RFC test vectors whose nonce does not have Styx's
// form. Protocol code uses the counter API above.
void aead_encrypt_nonce(SecretKey32 const& key, std::span<u8 const, aead_nonce_size> nonce,
                        std::span<u8 const> ad, std::span<u8> data,
                        std::span<u8, aead_tag_size> tag) noexcept;

[[nodiscard]] std::expected<void, CryptoError>
aead_decrypt_nonce(SecretKey32 const& key, std::span<u8 const, aead_nonce_size> nonce,
                   std::span<u8 const> ad, std::span<u8> data,
                   std::span<u8 const, aead_tag_size> tag) noexcept;

// True when the calls above use the one-pass AEAD (decision 0047).
[[nodiscard]] bool aead_one_pass() noexcept;

// EverCrypt's AEAD, always: the reference the one-pass AEAD is tested
// against.
void aead_encrypt_hacl(SecretKey32 const& key, std::span<u8 const, aead_nonce_size> nonce,
                       std::span<u8 const> ad, std::span<u8> data,
                       std::span<u8, aead_tag_size> tag) noexcept;

[[nodiscard]] std::expected<void, CryptoError>
aead_decrypt_hacl(SecretKey32 const& key, std::span<u8 const, aead_nonce_size> nonce,
                  std::span<u8 const> ad, std::span<u8> data,
                  std::span<u8 const, aead_tag_size> tag) noexcept;

} // namespace detail
} // namespace styx::crypto
