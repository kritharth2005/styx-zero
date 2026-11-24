#include "styx/crypto/xaead.hpp"

#include <array>
#include <bit>

namespace styx::crypto {
namespace {

u32 load32_le(std::span<u8 const, 4> b) noexcept
{
    return static_cast<u32>(b[0]) | (static_cast<u32>(b[1]) << 8U) |
           (static_cast<u32>(b[2]) << 16U) | (static_cast<u32>(b[3]) << 24U);
}

void store32_le(std::span<u8, 4> b, u32 v) noexcept
{
    b[0] = static_cast<u8>(v);
    b[1] = static_cast<u8>(v >> 8U);
    b[2] = static_cast<u8>(v >> 16U);
    b[3] = static_cast<u8>(v >> 24U);
}

void quarter_round(std::array<u32, 16>& s, usize a, usize b, usize c, usize d) noexcept
{
    s.at(a) += s.at(b);
    s.at(d) = std::rotl(s.at(d) ^ s.at(a), 16);
    s.at(c) += s.at(d);
    s.at(b) = std::rotl(s.at(b) ^ s.at(c), 12);
    s.at(a) += s.at(b);
    s.at(d) = std::rotl(s.at(d) ^ s.at(a), 8);
    s.at(c) += s.at(d);
    s.at(b) = std::rotl(s.at(b) ^ s.at(c), 7);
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
    std::array<u32, 16> s{0x61707865U, 0x3320646eU, 0x79622d32U, 0x6b206574U};
    auto const k = key.bytes();
    for (usize i = 0; i < 8; ++i) {
        s.at(4 + i) = load32_le(k.subspan(4 * i).first<4>());
    }
    for (usize i = 0; i < 4; ++i) {
        s.at(12 + i) = load32_le(nonce.subspan(4 * i).first<4>());
    }
    for (int round = 0; round < 10; ++round) {
        quarter_round(s, 0, 4, 8, 12);
        quarter_round(s, 1, 5, 9, 13);
        quarter_round(s, 2, 6, 10, 14);
        quarter_round(s, 3, 7, 11, 15);
        quarter_round(s, 0, 5, 10, 15);
        quarter_round(s, 1, 6, 11, 12);
        quarter_round(s, 2, 7, 8, 13);
        quarter_round(s, 3, 4, 9, 14);
    }
    auto out = subkey.mutable_bytes();
    for (usize i = 0; i < 4; ++i) {
        store32_le(out.subspan(4 * i).first<4>(), s.at(i));
        store32_le(out.subspan(16 + 4 * i).first<4>(), s.at(12 + i));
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
