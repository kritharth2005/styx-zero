#include "deterministic_random.hpp"

#include "styx/core/types.hpp"
#include "styx/crypto/blake2s.hpp"

#include <algorithm>
#include <gtest/gtest.h>

#include <array>
#include <span>
#include <vector>

namespace styx::testing {
namespace {

constexpr std::array<u8, 32> seed_a{1};
constexpr std::array<u8, 32> seed_b{2};

std::vector<u8> draw(DeterministicRandom& r, usize n)
{
    std::vector<u8> v(n);
    r.fill(v);
    return v;
}

TEST(DeterministicRandomTest, SameSeedSameStream)
{
    DeterministicRandom a(seed_a);
    DeterministicRandom b(seed_a);
    EXPECT_EQ(draw(a, 100), draw(b, 100));
}

TEST(DeterministicRandomTest, DifferentSeedsDiffer)
{
    DeterministicRandom a(seed_a);
    DeterministicRandom b(seed_b);
    EXPECT_NE(draw(a, 32), draw(b, 32));
}

TEST(DeterministicRandomTest, StreamDoesNotDependOnFillSizes)
{
    DeterministicRandom whole(seed_a);
    DeterministicRandom pieces(seed_a);
    auto const expected = draw(whole, 100);
    std::vector<u8> got;
    for (usize const n : {1U, 31U, 1U, 32U, 0U, 35U}) {
        auto const part = draw(pieces, n);
        got.insert(got.end(), part.begin(), part.end());
    }
    EXPECT_EQ(got, expected);
}

TEST(DeterministicRandomTest, FirstBlockIsHashOfSeedAndZero)
{
    std::array<u8, 40> in{};
    std::ranges::copy(seed_a, in.begin());
    std::array<u8, 32> expected{};
    crypto::hash(expected, in);
    DeterministicRandom r(seed_a);
    std::array<u8, 32> got{};
    r.fill(got);
    EXPECT_EQ(got, expected);
}

} // namespace
} // namespace styx::testing
