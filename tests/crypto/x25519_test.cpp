// X25519 wrapper (feature 1 §2.1, DH) against RFC 7748.
#include "styx/crypto/x25519.hpp"

#include "styx/core/types.hpp"
#include "styx/crypto/error.hpp"
#include "styx/crypto/secret.hpp"

#include "test_hex.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <span>

namespace styx::crypto {
namespace {

using test::hex_array;
using test::hex_key;

std::array<u8, 32> shared_bytes(SecretKey32 const& s)
{
    std::array<u8, 32> out{};
    std::ranges::copy(s.bytes(), out.begin());
    return out;
}

// RFC 7748 §5.2, first type of test vector.
TEST(X25519Test, Rfc7748Section5_2Vectors)
{
    struct Case {
        char const* scalar;
        char const* u;
        char const* out;
    };
    std::array const cases = {
        Case{.scalar = "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
             .u = "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
             .out = "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"},
        Case{.scalar = "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
             .u = "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
             .out = "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"},
    };
    for (auto const& c : cases) {
        SecretKey32 shared;
        auto const u = hex_array<32>(c.u);
        ASSERT_TRUE(x25519_dh(shared, hex_key(c.scalar), u).has_value());
        EXPECT_EQ(shared_bytes(shared), hex_array<32>(c.out));
    }
}

// RFC 7748 §5.2, second type: k = X25519(k, u), u = old k, from k = u = 9.
TEST(X25519Test, Rfc7748Section5_2Iterated)
{
    std::array<u8, 32> k{9};
    std::array<u8, 32> u{9};
    for (int i = 1; i <= 1000; ++i) {
        SecretKey32 const scalar{std::span<u8 const, 32>{k}};
        SecretKey32 next;
        ASSERT_TRUE(x25519_dh(next, scalar, u).has_value());
        u = k;
        k = shared_bytes(next);
        if (i == 1) {
            EXPECT_EQ(k, hex_array<32>(
                             "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"));
        }
    }
    EXPECT_EQ(k, hex_array<32>("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"));
}

// RFC 7748 §6.1.
TEST(X25519Test, Rfc7748Section6_1KeyExchange)
{
    auto const a = hex_key("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    auto const b = hex_key("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    auto const pa = x25519_public_key(a);
    auto const pb = x25519_public_key(b);
    EXPECT_EQ(pa,
              hex_array<32>("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
    EXPECT_EQ(pb,
              hex_array<32>("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));

    SecretKey32 k_ab;
    SecretKey32 k_ba;
    ASSERT_TRUE(x25519_dh(k_ab, a, pb).has_value());
    ASSERT_TRUE(x25519_dh(k_ba, b, pa).has_value());
    auto const k =
        hex_array<32>("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    EXPECT_EQ(shared_bytes(k_ab), k);
    EXPECT_EQ(shared_bytes(k_ba), k);
}

// §2.1: an all-zero result is an error. §10.3: low-order points are rejected.
TEST(X25519Test, AllZeroResultIsRejectedAndLeavesZeroOutput)
{
    auto const priv = hex_key("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    // u = 0 and u = 1 have small order, and so does the order-8 point below
    // (a commonly blocklisted one). Each gives an all-zero result, which was
    // checked independently with Python's `cryptography`, since it refuses all-zero results.
    std::array<std::array<u8, 32>, 3> const low_order = {
        std::array<u8, 32>{},
        std::array<u8, 32>{1},
        hex_array<32>("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
    };
    for (auto const& pub : low_order) {
        SecretKey32 shared{std::span<u8 const, 32>{
            hex_array<32>("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")}};
        auto const r = x25519_dh(shared, priv, pub);
        ASSERT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), CryptoError::all_zero_shared_secret);
        EXPECT_TRUE(std::ranges::all_of(shared.bytes(), [](u8 x) { return x == 0; }));
    }
}

} // namespace
} // namespace styx::crypto
