#include "styx/crypto/x25519.hpp"

#include "styx/core/types.hpp"
#include "styx/crypto/error.hpp"
#include "styx/crypto/secret.hpp"

#include "styx/crypto/detail/hacl.hpp"

#include <EverCrypt_AutoConfig2.h>
#include <EverCrypt_Curve25519.h>
#include <expected>
#include <span>

namespace styx::crypto {
namespace {

// Same as in aead.cpp: a program may link X25519 without the AEAD, and the
// BMI2/ADX path is only chosen after EverCrypt_AutoConfig2_init(). The
// function is idempotent, so running it from both files is harmless.
[[gnu::constructor]] void init_cpu_dispatch() noexcept
{
    EverCrypt_AutoConfig2_init();
}

} // namespace

X25519PublicKey x25519_public_key(SecretKey32 const& private_key) noexcept
{
    X25519PublicKey pub{};
    EverCrypt_Curve25519_secret_to_public(pub.data(), detail::in(private_key.bytes()));
    return pub;
}

std::expected<void, CryptoError> x25519_dh(SecretKey32& shared, SecretKey32 const& private_key,
                                           std::span<u8 const, x25519_key_size> public_key) noexcept
{
    // ecdh returns false when the result is all zero (checked in constant
    // time by HACL*), and has then written that zero result.
    if (!EverCrypt_Curve25519_ecdh(shared.mutable_bytes().data(), detail::in(private_key.bytes()),
                                   detail::in(public_key))) {
        shared.wipe();
        return std::unexpected(CryptoError::all_zero_shared_secret);
    }
    return {};
}

} // namespace styx::crypto
