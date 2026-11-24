// TAI64N timestamps and the Styx rule (feature 1 §2.3, decision 0006).
#include "styx/session/tai64n.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"

#include <gtest/gtest.h>

#include <optional>

namespace styx::session {
namespace {

u64 secs(Tai64n const& t)
{
    u64 v = 0;
    for (usize i = 0; i < 8; ++i) {
        v = (v << 8U) | t.at(i);
    }
    return v;
}

u32 nanos(Tai64n const& t)
{
    u32 v = 0;
    for (usize i = 8; i < 12; ++i) {
        v = (v << 8U) | t.at(i);
    }
    return v;
}

TEST(Tai64nTest, BaseIs2To62Plus10AndNanosecondsRoundDownTo2To24)
{
    auto const t = tai64n(WallTime{.unix_seconds = 1'000'000'000, .nanoseconds = 123'456'789});
    EXPECT_EQ(secs(t), (u64{1} << 62U) + 10 + 1'000'000'000);
    EXPECT_EQ(nanos(t), 117'440'512U); // 7 · 2^24
}

TEST(Tai64nTest, NewerComparesNumerically)
{
    auto const a = tai64n(WallTime{.unix_seconds = 100, .nanoseconds = 0});
    auto const b = tai64n(WallTime{.unix_seconds = 100, .nanoseconds = 1U << 24U});
    auto const c = tai64n(WallTime{.unix_seconds = 101, .nanoseconds = 0});
    EXPECT_TRUE(tai64n_newer(b, a));
    EXPECT_TRUE(tai64n_newer(c, b));
    EXPECT_FALSE(tai64n_newer(a, a));
    EXPECT_FALSE(tai64n_newer(a, c));
    // Within one 2^24 ns step the rounded values are equal: not newer.
    EXPECT_FALSE(tai64n_newer(tai64n(WallTime{.unix_seconds = 100, .nanoseconds = 5}), a));
}

// §10.2: strictly increasing across a wall clock that steps back an hour.
TEST(TimestampSourceTest, StrictlyIncreasingWhenTheClockStepsBack)
{
    TimestampSource src;
    auto const a = src.next(WallTime{.unix_seconds = 1'000'000'000, .nanoseconds = 500'000'000});
    auto const b = src.next(WallTime{.unix_seconds = 1'000'000'000 - 3600, .nanoseconds = 0});
    auto const c = src.next(WallTime{.unix_seconds = 1'000'000'000 - 3600, .nanoseconds = 0});
    EXPECT_TRUE(tai64n_newer(b, a));
    EXPECT_TRUE(tai64n_newer(c, b));
    EXPECT_EQ(src.wall_clock_behind_count(), 2U);
    EXPECT_EQ(src.last_sent(), std::optional{c});
}

TEST(TimestampSourceTest, StepCarriesIntoTheNextSecond)
{
    TimestampSource src;
    u32 const last_unit = 59U << 24U; // largest multiple of 2^24 below 1e9
    (void)src.next(WallTime{.unix_seconds = 5, .nanoseconds = last_unit});
    auto const second = src.next(WallTime{.unix_seconds = 5, .nanoseconds = last_unit});
    EXPECT_EQ(secs(second), (u64{1} << 62U) + 10 + 6);
    EXPECT_EQ(nanos(second), 0U);
}

TEST(TimestampSourceTest, RestoredValueIsRespected)
{
    TimestampSource src;
    auto const saved = tai64n(WallTime{.unix_seconds = 2'000'000'000, .nanoseconds = 0});
    src.restore_last_sent(saved);
    EXPECT_TRUE(
        tai64n_newer(src.next(WallTime{.unix_seconds = 1'000'000'000, .nanoseconds = 0}), saved));
}

} // namespace
} // namespace styx::session
