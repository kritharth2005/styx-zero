// KDF1..3 (feature 1 §2.1) against tests/vectors/primitives.json.
#include "styx/crypto/kdf.hpp"

#include "styx/core/types.hpp"
#include "styx/crypto/secret.hpp"

#include "primitives.hpp"
#include "test_hex.hpp"

#include <gtest/gtest.h>

#include <vector>

namespace styx::crypto {
namespace {

using test::hex;
using test::hex_key;
namespace pv = vectors::primitives;

std::vector<u8> v(SecretKey32 const& k)
{
    return {k.bytes().begin(), k.bytes().end()};
}

TEST(KdfTest, MatchesPrimitiveVectors)
{
    for (auto const& c : pv::kdf) {
        auto const key = hex_key(c.key);
        auto const input = hex(c.input);
        SecretKey32 t1;
        SecretKey32 t2;
        SecretKey32 t3;
        kdf1(t1, key.bytes(), input);
        EXPECT_EQ(v(t1), hex(c.t1));
        kdf2(t1, t2, key.bytes(), input);
        EXPECT_EQ(v(t1), hex(c.t1));
        EXPECT_EQ(v(t2), hex(c.t2));
        kdf3(t1, t2, t3, key.bytes(), input);
        EXPECT_EQ(v(t1), hex(c.t1));
        EXPECT_EQ(v(t2), hex(c.t2));
        EXPECT_EQ(v(t3), hex(c.t3));
    }
}

// The handshake writes the new chaining key over the old one:
// C = KDF1(C, x), (C, k) = KDF2(C, x), (C, τ, k) = KDF3(C, x) (§2.2).
TEST(KdfTest, FirstOutputMayAliasTheKey)
{
    for (auto const& c : pv::kdf) {
        auto const input = hex(c.input);
        SecretKey32 ck = hex_key(c.key);
        kdf1(ck, ck.bytes(), input);
        EXPECT_EQ(v(ck), hex(c.t1));

        ck = hex_key(c.key);
        SecretKey32 k2;
        kdf2(ck, k2, ck.bytes(), input);
        EXPECT_EQ(v(ck), hex(c.t1));
        EXPECT_EQ(v(k2), hex(c.t2));

        ck = hex_key(c.key);
        SecretKey32 tau;
        SecretKey32 k3;
        kdf3(ck, tau, k3, ck.bytes(), input);
        EXPECT_EQ(v(ck), hex(c.t1));
        EXPECT_EQ(v(tau), hex(c.t2));
        EXPECT_EQ(v(k3), hex(c.t3));
    }
}

} // namespace
} // namespace styx::crypto
