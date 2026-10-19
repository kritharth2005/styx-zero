#include "styx/core/types.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <limits>
#include <type_traits>

namespace {

// The aliases must keep their width on the 32-bit build (feature 1, A3 and
// §10.3: 64-bit counters on 32-bit targets).
static_assert(std::is_same_v<styx::u64, std::uint64_t>);
static_assert(std::numeric_limits<styx::u64>::digits == 64);
static_assert(std::numeric_limits<styx::u32>::digits == 32);
static_assert(std::numeric_limits<styx::u16>::digits == 16);
static_assert(std::numeric_limits<styx::u8>::digits == 8);
static_assert(std::numeric_limits<styx::i64>::digits + 1 == 64); // digits excludes the sign bit

TEST(TypesTest, U64HoldsFullRangeOnEveryTarget)
{
    styx::u64 const max = std::numeric_limits<styx::u64>::max();
    EXPECT_EQ(max, 0xFFFF'FFFF'FFFF'FFFFULL);
}

} // namespace
