// BLAKE2s-based primitives (feature 1 §2.1: HASH, MAC, HMAC) against
// RFC 7693 and tests/vectors/primitives.json.
#include "styx/crypto/blake2s.hpp"

#include "styx/core/types.hpp"

#include "primitives.hpp"
#include "test_hex.hpp"

#include <Hacl_Hash_Blake2s.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <span>
#include <vector>

namespace styx::crypto {
namespace {

using test::hex;
namespace pv = vectors::primitives;

// RFC 7693 Appendix E: the BLAKE2s self-test (unkeyed and keyed hashes of
// several lengths, folded into one "hash of hashes"). Run against the
// vendored HACL* directly: the Styx wrappers fix the output and key sizes,
// and this checks the primitive underneath them at every size the RFC uses.
TEST(Blake2sTest, Rfc7693AppendixESelfTest)
{
    auto seq = [](std::span<u8> out, u32 seed) {
        u32 a = 0xDEAD4BADU * seed;
        u32 b = 1;
        for (auto& byte : out) {
            u32 const t = a + b;
            a = b;
            b = t;
            byte = static_cast<u8>(t >> 24U);
        }
    };
    std::array<usize, 4> const md_lens = {16, 20, 28, 32};
    std::array<usize, 6> const in_lens = {0, 3, 64, 65, 255, 1024};
    std::vector<u8> all;
    for (usize const outlen : md_lens) {
        for (usize const inlen : in_lens) {
            // At least one byte allocated: HACL* must not see a null
            // pointer even when the length is 0 (see detail::in).
            std::vector<u8> in(std::max<usize>(inlen, 1));
            seq(std::span{in}.first(inlen), static_cast<u32>(inlen));
            std::vector<u8> md(outlen);
            Hacl_Hash_Blake2s_hash_with_key(md.data(), static_cast<u32>(outlen), in.data(),
                                            static_cast<u32>(inlen), nullptr, 0);
            all.insert(all.end(), md.begin(), md.end());
            std::vector<u8> key(outlen);
            seq(key, static_cast<u32>(outlen));
            Hacl_Hash_Blake2s_hash_with_key(md.data(), static_cast<u32>(outlen), in.data(),
                                            static_cast<u32>(inlen), key.data(),
                                            static_cast<u32>(outlen));
            all.insert(all.end(), md.begin(), md.end());
        }
    }
    std::array<u8, 32> grand{};
    hash(grand, all);
    EXPECT_EQ(grand, test::hex_array<32>(
                         "6a411f08ce25adcdfb02aba641451cec53c598b24f4fc787fbdc88797f4c1dfe"));
}

// RFC 7693 Appendix B.
TEST(Blake2sTest, Rfc7693AppendixBAbc)
{
    std::array<u8, hash_size> out{};
    std::array<u8, 3> const abc = {'a', 'b', 'c'};
    hash(out, abc);
    EXPECT_EQ(out, test::hex_array<32>(
                       "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"));
}

template <typename T>
std::vector<u8> as_vec(T const& a)
{
    return {a.begin(), a.end()};
}

TEST(Blake2sTest, HashMatchesPrimitiveVectors)
{
    for (auto const& c : pv::hash) {
        std::array<u8, hash_size> out{};
        hash(out, hex(c.input));
        EXPECT_EQ(as_vec(out), hex(c.output)) << "input length " << c.input.size() / 2;
    }
}

TEST(Blake2sTest, MacIsKeyedBlake2s128)
{
    for (auto const& c : pv::mac) {
        std::array<u8, mac_size> out{};
        mac(out, hex(c.key), hex(c.input));
        EXPECT_EQ(as_vec(out), hex(c.output))
            << "key " << c.key.size() / 2 << " input " << c.input.size() / 2;
    }
}

TEST(Blake2sTest, HmacIsRfc2104OverBlake2s)
{
    for (auto const& c : pv::hmac) {
        std::array<u8, hmac_size> out{};
        hmac(out, hex(c.key), hex(c.input));
        EXPECT_EQ(as_vec(out), hex(c.output))
            << "key " << c.key.size() / 2 << " input " << c.input.size() / 2;
    }
}

// §2.1's warning: MAC and HMAC are different constructions over the same hash.
TEST(Blake2sTest, MacAndHmacDiffer)
{
    std::array<u8, 32> const key{1, 2, 3};
    std::array<u8, 5> const data{4, 5, 6, 7, 8};
    std::array<u8, mac_size> m{};
    std::array<u8, hmac_size> h{};
    mac(m, key, data);
    hmac(h, key, data);
    EXPECT_FALSE(std::equal(m.begin(), m.end(), h.begin()));
}

} // namespace
} // namespace styx::crypto
