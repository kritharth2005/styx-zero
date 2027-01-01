// ChaCha20-Poly1305 wrapper (feature 1 §2.1, AEAD) against RFC 8439, and the
// in-place contract the send and receive paths rely on (§5, §6).
#include "styx/crypto/aead.hpp"

#include "styx/core/types.hpp"
#include "styx/crypto/error.hpp"
#include "styx/crypto/secret.hpp"

#include "test_hex.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <random>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace styx::crypto {
namespace {

using test::hex;
using test::hex_array;
using test::hex_key;

// RFC 8439 §2.8.2 (sender id 7: its nonce's fixed part is not zero, so this
// goes through the raw-nonce entry point).
TEST(AeadTest, Rfc8439Section2_8_2)
{
    auto const key = hex_key("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    auto const nonce = hex_array<12>("070000004041424344454647");
    auto const aad = hex("50515253c0c1c2c3c4c5c6c7");
    auto data = hex("4c616469657320616e642047656e746c656d656e206f662074686520636c6173"
                    "73206f66202739393a204966204920636f756c64206f6666657220796f75206f"
                    "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
                    "637265656e20776f756c642062652069742e");
    auto const plaintext = data;
    std::array<u8, aead_tag_size> tag{};
    detail::aead_encrypt_nonce(key, nonce, aad, data, tag);
    EXPECT_EQ(data, hex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
                        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
                        "3ff4def08e4b7a9de576d26586cec64b6116"));
    EXPECT_EQ(tag, hex_array<16>("1ae10b594f09e26a7e902ecbd0600691"));

    ASSERT_TRUE(detail::aead_decrypt_nonce(key, nonce, aad, data, tag).has_value());
    EXPECT_EQ(data, plaintext);
}

// RFC 8439 Appendix A.5. Its nonce is 4 zero bytes then 01..08, which is the
// Styx nonce for counter 0x0807060504030201 (§2.1: u64 little-endian).
TEST(AeadTest, Rfc8439AppendixA5ThroughTheCounterNonce)
{
    auto const key = hex_key("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0");
    u64 const counter = 0x0807060504030201ULL;
    auto const aad = hex("f33388860000000000004e91");
    auto data = hex(
        "64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb24c6cfc18755d43eea09ee94e"
        "382d26b0bdb7b73c321b0100d4f03b7f355894cf332f830e710b97ce98c8a84abd0b948114ad176e008d33bd"
        "60f982b1ff37c8559797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4b9166c76"
        "7b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523eaf4534d7f83fa1155b0047718cbc546a"
        "0d072b04b3564eea1b422273f548271a0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a67276"
        "27097a1049e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29a6ad5cb4022b0270"
        "9b");
    auto const tag = hex_array<16>("eead9d67890cbb22392336fea1851f38");
    ASSERT_TRUE(aead_decrypt(key, counter, aad, data, tag).has_value());
    // The RFC's plaintext begins "Internet-Drafts are draft documents valid for a maximum of six".
    std::string const text(data.begin(), data.end());
    EXPECT_EQ(text.substr(0, 63),
              "Internet-Drafts are draft documents valid for a maximum of six ");
    EXPECT_EQ(data.size(), 265U);

    // Encrypting the plaintext again restores the RFC's ciphertext and tag.
    std::array<u8, aead_tag_size> again{};
    aead_encrypt(key, counter, aad, data, again);
    EXPECT_EQ(again, tag);
}

TEST(AeadTest, CounterNonceIsFourZeroBytesThenLittleEndianCounter)
{
    auto const key = hex_key("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    u64 const counter = 0x1122334455667788ULL;
    auto const nonce = hex_array<12>("000000008877665544332211");
    std::vector<u8> a(100, 0x5a);
    std::vector<u8> b = a;
    std::array<u8, aead_tag_size> ta{};
    std::array<u8, aead_tag_size> tb{};
    aead_encrypt(key, counter, {}, a, ta);
    detail::aead_encrypt_nonce(key, nonce, {}, b, tb);
    EXPECT_EQ(a, b);
    EXPECT_EQ(ta, tb);
}

// §6.1 step 6 drops on failure; the buffer must be left as it was, so a
// forged packet can neither change state nor leak partial plaintext.
TEST(AeadTest, FailedDecryptionLeavesTheBufferUnchanged)
{
    auto const key = hex_key("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    for (usize const len : {usize{0}, usize{1}, usize{16}, usize{1420}}) {
        std::vector<u8> data(len, 0x33);
        std::array<u8, aead_tag_size> tag{};
        aead_encrypt(key, 7, {}, data, tag);
        auto const ciphertext = data;
        tag[0] ^= 1U;
        auto const r = aead_decrypt(key, 7, {}, data, tag);
        ASSERT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), CryptoError::authentication_failed);
        EXPECT_EQ(data, ciphertext);
        tag[0] ^= 1U;
        EXPECT_FALSE(aead_decrypt(key, 8, {}, data, tag).has_value()) << "wrong counter accepted";
        ASSERT_TRUE(aead_decrypt(key, 7, {}, data, tag).has_value());
        EXPECT_EQ(data, std::vector<u8>(len, 0x33));
    }
}

// Decision 0047: the one-pass AEAD gives EverCrypt's output at every length
// around its 448-byte first pass and the 512-byte chunks, with and
// without AD, and rejects a flipped bit anywhere without writing.
TEST(AeadTest, OnePassMatchesEverCryptAtEveryLength)
{
    if (!detail::aead_one_pass()) {
        GTEST_SKIP() << "no AVX2: the one-pass AEAD is not used";
    }
    std::mt19937 rng(47); // NOLINT(cert-msc32-c,cert-msc51-cpp): fixed seed, reproducible
    auto byte = [&rng] {
        return static_cast<u8>(rng());
    };
    constexpr usize max_len = 1600;
    for (usize len = 0; len <= max_len; ++len) {
        std::array<u8, aead_key_size> kb{};
        for (auto& b : kb) {
            b = byte();
        }
        SecretKey32 const key{std::span<u8 const, aead_key_size>{kb}};
        std::array<u8, aead_nonce_size> nonce{};
        for (auto& b : nonce) {
            b = byte();
        }
        std::vector<u8> ad(len % 3 == 0 ? 0 : (len % 37), 0);
        for (auto& b : ad) {
            b = byte();
        }
        std::vector<u8> plain(len);
        for (auto& b : plain) {
            b = byte();
        }
        auto a = plain;
        auto b = plain;
        std::array<u8, aead_tag_size> ta{};
        std::array<u8, aead_tag_size> tb{};
        detail::aead_encrypt_nonce(key, nonce, ad, a, ta);
        detail::aead_encrypt_hacl(key, nonce, ad, b, tb);
        ASSERT_EQ(a, b) << "len " << len;
        ASSERT_EQ(ta, tb) << "len " << len;
        if (len != 0) {
            auto const at = static_cast<usize>(rng() % len);
            a.at(at) ^= 0x80U;
            auto const forged = a;
            ASSERT_FALSE(detail::aead_decrypt_nonce(key, nonce, ad, a, ta).has_value());
            ASSERT_EQ(a, forged) << "len " << len;
            a.at(at) ^= 0x80U;
        }
        ASSERT_TRUE(detail::aead_decrypt_nonce(key, nonce, ad, a, ta).has_value());
        ASSERT_EQ(a, plain) << "len " << len;
        ASSERT_TRUE(detail::aead_decrypt_hacl(key, nonce, ad, b, tb).has_value());
    }
}

// Feature 5 §5.4: helper threads run the one-pass AEAD and EverCrypt's on
// random lengths (0 to 65,535), alignments and headroom offsets; they agree.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST(AeadTest, OnePassMatchesEverCryptFromHelperThreads)
{
    if (!detail::aead_one_pass()) {
        GTEST_SKIP() << "no AVX2: the one-pass AEAD is not used";
    }
    constexpr int threads = 4;
    constexpr int rounds = 150;
    constexpr usize max_len = 65'535;
    constexpr usize max_offset = 127;
    std::atomic<int> bad{0};
    std::vector<std::thread> ts;
    ts.reserve(threads);
    for (int t = 0; t < threads; ++t) {
        ts.emplace_back([&bad, t] {
            std::mt19937 rng(
                static_cast<u32>(540 + t)); // NOLINT(cert-msc32-c,cert-msc51-cpp): fixed seed
            auto byte = [&rng] {
                return static_cast<u8>(rng());
            };
            std::vector<u8> a(max_offset + max_len);
            std::vector<u8> b(max_offset + max_len);
            for (int r = 0; r < rounds; ++r) {
                // Half the rounds stay at packet sizes, where most traffic is.
                usize const len = r % 2 == 0 ? rng() % 2049 : rng() % (max_len + 1);
                usize const oa = rng() % (max_offset + 1);
                usize const ob = rng() % (max_offset + 1);
                std::array<u8, aead_key_size> kb{};
                for (auto& x : kb) {
                    x = byte();
                }
                SecretKey32 const key{std::span<u8 const, aead_key_size>{kb}};
                std::array<u8, aead_nonce_size> nonce{};
                for (auto& x : nonce) {
                    x = byte();
                }
                std::vector<u8> ad(rng() % 33);
                for (auto& x : ad) {
                    x = byte();
                }
                std::vector<u8> plain(len);
                for (auto& x : plain) {
                    x = byte();
                }
                auto const da = std::span<u8>(a).subspan(oa, len);
                auto const db = std::span<u8>(b).subspan(ob, len);
                std::ranges::copy(plain, da.begin());
                std::ranges::copy(plain, db.begin());
                std::array<u8, aead_tag_size> ta{};
                std::array<u8, aead_tag_size> tb{};
                detail::aead_encrypt_nonce(key, nonce, ad, da, ta);
                detail::aead_encrypt_hacl(key, nonce, ad, db, tb);
                bool ok = ta == tb && std::ranges::equal(da, db);
                ok = ok && detail::aead_decrypt_nonce(key, nonce, ad, db, tb).has_value();
                ok = ok && detail::aead_decrypt_hacl(key, nonce, ad, da, ta).has_value();
                ok = ok && std::ranges::equal(da, plain) && std::ranges::equal(db, plain);
                if (!ok) {
                    bad.fetch_add(1, std::memory_order_relaxed);
                }
            }
        });
    }
    for (auto& t : ts) {
        t.join();
    }
    EXPECT_EQ(bad.load(), 0);
}

} // namespace
} // namespace styx::crypto
