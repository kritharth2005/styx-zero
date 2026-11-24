// XChaCha20-Poly1305 (feature 1 §2.1 XAEAD, K2 / decision 0008) against
// draft-irtf-cfrg-xchacha-03 and the cookie-reply golden vector.
#include "styx/crypto/xaead.hpp"

#include "styx/core/types.hpp"
#include "styx/crypto/aead.hpp"
#include "styx/crypto/error.hpp"
#include "styx/crypto/secret.hpp"

#include "handshake_cookie.hpp"
#include "test_hex.hpp"

#include <gtest/gtest.h>

#include <array>
#include <vector>

namespace styx::crypto {
namespace {

using test::hex;
using test::hex_array;
using test::hex_key;

// draft-irtf-cfrg-xchacha-03 §2.2.1.
TEST(XaeadTest, HChaCha20DraftSection2_2_1)
{
    auto const key = hex_key("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    auto const nonce = hex_array<16>("000000090000004a0000000031415927");
    SecretKey32 subkey;
    hchacha20(subkey, key, nonce);
    EXPECT_EQ(std::vector<u8>(subkey.bytes().begin(), subkey.bytes().end()),
              hex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"));
}

// draft-irtf-cfrg-xchacha-03 Appendix A.3.1.
TEST(XaeadTest, DraftAppendixA3_1)
{
    auto const key = hex_key("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    auto const nonce = hex_array<24>("404142434445464748494a4b4c4d4e4f5051525354555657");
    auto const aad = hex("50515253c0c1c2c3c4c5c6c7");
    auto const plaintext = hex("4c616469657320616e642047656e746c656d656e206f662074686520636c6173"
                               "73206f66202739393a204966204920636f756c64206f6666657220796f75206f"
                               "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
                               "637265656e20776f756c642062652069742e");
    auto data = plaintext;
    std::array<u8, aead_tag_size> tag{};
    xaead_encrypt(key, nonce, aad, data, tag);
    EXPECT_EQ(data, hex("bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
                        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
                        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
                        "21f9664c97637da9768812f615c68b13b52e"));
    EXPECT_EQ(tag, hex_array<16>("c0875924c1c7987947deafd8780acf49"));

    ASSERT_TRUE(xaead_decrypt(key, nonce, aad, data, tag).has_value());
    EXPECT_EQ(data, plaintext);

    // A corrupted tag is rejected and leaves the ciphertext unchanged.
    xaead_encrypt(key, nonce, aad, data, tag);
    auto const ciphertext = data;
    tag[15] ^= 1U;
    auto const r = xaead_decrypt(key, nonce, aad, data, tag);
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error(), CryptoError::authentication_failed);
    EXPECT_EQ(data, ciphertext);
}

// The cookie reply in tests/vectors/handshake_cookie.json (§1.4): the
// encrypted cookie is XAEAD(key, nonce, cookie, mac1 of the answered message).
TEST(XaeadTest, CookieReplyGoldenVector)
{
    namespace v = vectors::handshake_cookie;
    auto const key = hex_key(v::cookie_reply__key);
    auto const nonce = hex_array<24>(v::cookie_reply__nonce);
    auto const ad = hex(v::cookie_reply__aad_mac1_of_answered_message);
    auto const message = hex(v::cookie_reply__message);
    ASSERT_EQ(message.size(), 64U);

    auto data = hex(v::cookie_reply__cookie);
    std::array<u8, aead_tag_size> tag{};
    xaead_encrypt(key, nonce, ad, data, tag);
    EXPECT_EQ(test::bytes_of(data, tag), std::vector<u8>(message.begin() + 32, message.end()));
}

} // namespace
} // namespace styx::crypto
