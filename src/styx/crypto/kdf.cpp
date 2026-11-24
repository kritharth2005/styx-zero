#include "styx/crypto/kdf.hpp"

#include "styx/core/types.hpp"
#include "styx/crypto/secret.hpp"

#include "styx/crypto/blake2s.hpp"

#include <algorithm>
#include <array>
#include <span>
#include <utility>

namespace styx::crypto {
namespace {

// τ(i−1) ‖ i: a 32-byte value and one counter byte.
constexpr usize kdf_block_size = hmac_size + 1;

// Writes τ1..τn into out[0..n). τ0 is computed first, so the outputs may
// alias `key`.
void kdf_n(std::span<SecretKey32* const> out, std::span<u8 const, 32> key,
           std::span<u8 const> input) noexcept
{
    SecretKey32 t0;
    hmac(t0.mutable_bytes(), key, input);

    // τi = HMAC(τ0, τ(i−1) ‖ i); τ1 has no previous value.
    Secret<kdf_block_size> block;
    auto b = block.mutable_bytes();
    usize len = 0;
    for (usize i = 0; i < out.size(); ++i) {
        b[len] = static_cast<u8>(i + 1);
        SecretKey32 t;
        hmac(t.mutable_bytes(), t0.bytes(), std::span<u8 const>{b.data(), len + 1});
        std::ranges::copy(t.bytes(), b.begin()); // becomes τ(i−1) for the next round
        len = hmac_size;
        *out[i] = std::move(t);
    }
}

} // namespace

void kdf1(SecretKey32& t1, std::span<u8 const, 32> key, std::span<u8 const> input) noexcept
{
    std::array<SecretKey32*, 1> const out = {&t1};
    kdf_n(out, key, input);
}

void kdf2(SecretKey32& t1, SecretKey32& t2, std::span<u8 const, 32> key,
          std::span<u8 const> input) noexcept
{
    std::array<SecretKey32*, 2> const out = {&t1, &t2};
    kdf_n(out, key, input);
}

void kdf3(SecretKey32& t1, SecretKey32& t2, SecretKey32& t3, std::span<u8 const, 32> key,
          std::span<u8 const> input) noexcept
{
    std::array<SecretKey32*, 3> const out = {&t1, &t2, &t3};
    kdf_n(out, key, input);
}

} // namespace styx::crypto
