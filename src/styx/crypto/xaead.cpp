#include "styx/crypto/xaead.hpp"

#include "styx/core/types.hpp"
#include "styx/crypto/aead.hpp"
#include "styx/crypto/error.hpp"
#include "styx/crypto/secret.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <expected>
#include <span>

namespace styx::crypto {
namespace {

using Word = u32;
using Block = std::array<Word, 16>;

// RFC 8439 §2.3: "expand 32-byte k", the first four words of the state.
constexpr std::array<Word, 4> sigma = {0x61707865U, 0x3320646eU, 0x79622d32U, 0x6b206574U};
// State layout (draft §2.2): words 4..11 are the key, 12..15 the nonce.
constexpr usize key_word = 4;
constexpr usize nonce_word = 12;
constexpr int double_rounds = 10; // 20 rounds
// Rotation amounts of the quarter round (RFC 8439 §2.1).
constexpr int rot_a = 16;
constexpr int rot_b = 12;
constexpr int rot_c = 8;
constexpr int rot_d = 7;
// One column round, then one diagonal round (RFC 8439 §2.3).
constexpr std::array<std::array<usize, 4>, 8> schedule = {{
    {0, 4, 8, 12},
    {1, 5, 9, 13},
    {2, 6, 10, 14},
    {3, 7, 11, 15},
    {0, 5, 10, 15},
    {1, 6, 11, 12},
    {2, 7, 8, 13},
    {3, 4, 9, 14},
}};

Word load32_le(std::span<u8 const, 4> b) noexcept
{
    Word v = 0;
    for (usize i = 0; i < 4; ++i) {
        v |= static_cast<Word>(b[i]) << (8U * i);
    }
    return v;
}

void store32_le(std::span<u8, 4> b, Word v) noexcept
{
    for (usize i = 0; i < 4; ++i) {
        b[i] = static_cast<u8>(v >> (8U * i));
    }
}

void quarter_round(Block& s, std::array<usize, 4> const& q) noexcept
{
    auto& a = s.at(q[0]);
    auto& b = s.at(q[1]);
    auto& c = s.at(q[2]);
    auto& d = s.at(q[3]);
    a += b;
    d = std::rotl(d ^ a, rot_a);
    c += d;
    b = std::rotl(b ^ c, rot_b);
    a += b;
    d = std::rotl(d ^ a, rot_c);
    c += d;
    b = std::rotl(b ^ c, rot_d);
}

// The 4 zero bytes ‖ nonce[16:24] of the inner ChaCha20-Poly1305 is the
// Styx counter nonce for counter = nonce[16:24] read as u64 little-endian.
u64 inner_counter(std::span<u8 const, xaead_nonce_size> nonce) noexcept
{
    u64 c = 0;
    for (usize i = 0; i < 8; ++i) {
        c |= static_cast<u64>(nonce[16 + i]) << (8U * i);
    }
    return c;
}

} // namespace

void hchacha20(SecretKey32& subkey, SecretKey32 const& key, std::span<u8 const, 16> nonce) noexcept
{
    // draft §2.2: the ChaCha20 state with the 128-bit nonce in words 12..15
    // and no block counter; 20 rounds; no final addition of the input
    // state; output words 0..3 and 12..15, little-endian.
    Block s{};
    std::ranges::copy(sigma, s.begin());
    auto const k = key.bytes();
    for (usize i = 0; i < 8; ++i) {
        s.at(key_word + i) = load32_le(k.subspan(4 * i).first<4>());
    }
    for (usize i = 0; i < 4; ++i) {
        s.at(nonce_word + i) = load32_le(nonce.subspan(4 * i).first<4>());
    }
    for (int round = 0; round < double_rounds; ++round) {
        for (auto const& q : schedule) {
            quarter_round(s, q);
        }
    }
    auto out = subkey.mutable_bytes();
    for (usize i = 0; i < 4; ++i) {
        store32_le(out.subspan(4 * i).first<4>(), s.at(i));
        store32_le(out.subspan(16 + (4 * i)).first<4>(), s.at(nonce_word + i));
    }
    // The state holds key-derived words.
    zeroize(std::as_writable_bytes(std::span{s}));
}

void xaead_encrypt(SecretKey32 const& key, std::span<u8 const, xaead_nonce_size> nonce,
                   std::span<u8 const> ad, std::span<u8> data,
                   std::span<u8, aead_tag_size> tag) noexcept
{
    SecretKey32 subkey;
    hchacha20(subkey, key, nonce.first<16>());
    aead_encrypt(subkey, inner_counter(nonce), ad, data, tag);
}

std::expected<void, CryptoError> xaead_decrypt(SecretKey32 const& key,
                                               std::span<u8 const, xaead_nonce_size> nonce,
                                               std::span<u8 const> ad, std::span<u8> data,
                                               std::span<u8 const, aead_tag_size> tag) noexcept
{
    SecretKey32 subkey;
    hchacha20(subkey, key, nonce.first<16>());
    return aead_decrypt(subkey, inner_counter(nonce), ad, data, tag);
}

} // namespace styx::crypto
