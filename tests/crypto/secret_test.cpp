// Secret material (docs/ENGINEERING.md, Ownership; invariant 6).
#include "styx/crypto/secret.hpp"

#include "styx/core/types.hpp"

#include "test_hex.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <span>
#include <type_traits>
#include <utility>

namespace styx::crypto {
namespace {

bool all_zero(std::span<u8 const> s)
{
    return std::ranges::all_of(s, [](u8 x) { return x == 0; });
}

static_assert(!std::is_copy_constructible_v<SecretKey32>);
static_assert(!std::is_copy_assignable_v<SecretKey32>);
static_assert(std::is_nothrow_move_constructible_v<SecretKey32>);
static_assert(std::is_nothrow_destructible_v<SecretKey32>);
static_assert(sizeof(SecretKey32) == 32);

TEST(SecretTest, DefaultIsZero)
{
    SecretKey32 const k;
    EXPECT_TRUE(all_zero(k.bytes()));
}

TEST(SecretTest, WipeZeroes)
{
    auto k = test::hex_key("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    EXPECT_FALSE(all_zero(k.bytes()));
    k.wipe();
    EXPECT_TRUE(all_zero(k.bytes()));
}

TEST(SecretTest, MoveLeavesTheSourceZeroed)
{
    auto a = test::hex_key("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    std::array<u8, 32> expected{};
    std::ranges::copy(a.bytes(), expected.begin());

    SecretKey32 b{std::move(a)};
    EXPECT_TRUE(std::ranges::equal(b.bytes(), expected));
    // Reading a moved-from Secret is defined: it is a zeroed key.
    // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move): defined, see above
    EXPECT_TRUE(all_zero(a.bytes()));

    SecretKey32 c;
    c = std::move(b);
    EXPECT_TRUE(std::ranges::equal(c.bytes(), expected));
    // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move): defined, see above
    EXPECT_TRUE(all_zero(b.bytes()));
}

TEST(SecretTest, ZeroizeClearsAnyBuffer)
{
    std::array<u8, 100> buf{};
    buf.fill(0xAB);
    zeroize(buf);
    EXPECT_TRUE(all_zero(buf));
}

} // namespace
} // namespace styx::crypto
