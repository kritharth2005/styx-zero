#include "styx/crypto/aead.hpp"

#include "styx/core/types.hpp"
#include "styx/crypto/error.hpp"
#include "styx/crypto/secret.hpp"

#include "styx/crypto/detail/hacl.hpp"

#include <EverCrypt_AutoConfig2.h>
#include <EverCrypt_Chacha20Poly1305.h>

#include <array>
#include <expected>
#include <span>

namespace styx::crypto {
namespace {

// EverCrypt's dispatch reads CPU feature flags that stay false (portable
// code only) until EverCrypt_AutoConfig2_init() runs. Running it as a
// constructor of this translation unit, which every AEAD user links,
// means it cannot be forgotten and costs nothing per call (x25519.cpp
// does the same for X25519 users). It only executes
// CPUID and writes static flags, so the order of static initialization does
// not matter.
[[gnu::constructor]] void init_cpu_dispatch() noexcept
{
    EverCrypt_AutoConfig2_init();
}

// A keepalive has an empty plaintext, whose data() may be null; HACL*
// must not get a null pointer even at length 0 (see detail::in).
u8* data_ptr(std::span<u8> data, u8& none) noexcept
{
    return data.empty() ? &none : data.data();
}

std::array<u8, aead_nonce_size> counter_nonce(u64 counter) noexcept
{
    std::array<u8, aead_nonce_size> n{};
    for (usize i = 0; i < 8; ++i) {
        n.at(4 + i) = static_cast<u8>(counter >> (8U * i));
    }
    return n;
}

} // namespace

namespace detail {

void aead_encrypt_nonce(SecretKey32 const& key, std::span<u8 const, aead_nonce_size> nonce,
                        std::span<u8 const> ad, std::span<u8> data,
                        std::span<u8, aead_tag_size> tag) noexcept
{
    // In place: `m` and `cipher` are the same buffer, which HACL* allows.
    u8 none = 0;
    u8* const d = data_ptr(data, none);
    EverCrypt_Chacha20Poly1305_aead_encrypt(in(key.bytes()), in(nonce), len32(ad.size()), in(ad),
                                            len32(data.size()), d, d, tag.data());
}

std::expected<void, CryptoError> aead_decrypt_nonce(SecretKey32 const& key,
                                                    std::span<u8 const, aead_nonce_size> nonce,
                                                    std::span<u8 const> ad, std::span<u8> data,
                                                    std::span<u8 const, aead_tag_size> tag) noexcept
{
    // Returns 0 on success; on failure HACL* leaves `m` (here also the
    // ciphertext) unchanged.
    u8 none = 0;
    u8* const d = data_ptr(data, none);
    u32 const r = EverCrypt_Chacha20Poly1305_aead_decrypt(
        in(key.bytes()), in(nonce), len32(ad.size()), in(ad), len32(data.size()), d, d, in(tag));
    if (r != 0) {
        return std::unexpected(CryptoError::authentication_failed);
    }
    return {};
}

} // namespace detail

void aead_encrypt(SecretKey32 const& key, u64 counter, std::span<u8 const> ad, std::span<u8> data,
                  std::span<u8, aead_tag_size> tag) noexcept
{
    auto const nonce = counter_nonce(counter);
    detail::aead_encrypt_nonce(key, nonce, ad, data, tag);
}

std::expected<void, CryptoError> aead_decrypt(SecretKey32 const& key, u64 counter,
                                              std::span<u8 const> ad, std::span<u8> data,
                                              std::span<u8 const, aead_tag_size> tag) noexcept
{
    auto const nonce = counter_nonce(counter);
    return detail::aead_decrypt_nonce(key, nonce, ad, data, tag);
}

} // namespace styx::crypto
