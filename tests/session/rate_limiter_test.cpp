// §3 step 4: the per-source token bucket.
#include "styx/session/rate_limiter.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/session/cookie.hpp"

#include "test_support.hpp"

#include <gtest/gtest.h>

#include <array>
#include <vector>

namespace styx::session {
namespace {

struct Limiter {
    test::QueueRandom rng{{std::vector<u8>(16, 1)}}; // the hash key
    RateLimiter lim;
    explicit Limiter(RateLimiterConfig c = {})
        : lim(c, rng)
    {
    }
};

SourceAddress const a = SourceAddress::v4({192, 0, 2, 1}, 1);

TEST(RateLimiterTest, BurstThenRefillAtTheRate)
{
    Limiter l;
    MonoTime const t{ns_per_s};
    for (int i = 0; i < 5; ++i) {
        EXPECT_TRUE(l.lim.allow(a, t)) << i;
    }
    EXPECT_FALSE(l.lim.allow(a, t));
    EXPECT_FALSE(l.lim.allow(a, t + (49 * ns_per_ms)));
    EXPECT_TRUE(l.lim.allow(a, t + (50 * ns_per_ms))) << "20/s: one token per 50 ms";
    EXPECT_FALSE(l.lim.allow(a, t + (50 * ns_per_ms)));
    // A long pause refills only up to the burst.
    MonoTime const later = t + (10 * ns_per_s);
    for (int i = 0; i < 5; ++i) {
        EXPECT_TRUE(l.lim.allow(a, later)) << i;
    }
    EXPECT_FALSE(l.lim.allow(a, later));
}

TEST(RateLimiterTest, PerAddressNotPerPort)
{
    Limiter l;
    MonoTime const t{ns_per_s};
    for (int i = 0; i < 5; ++i) {
        EXPECT_TRUE(l.lim.allow(SourceAddress::v4({192, 0, 2, 1}, static_cast<u16>(i)), t));
    }
    EXPECT_FALSE(l.lim.allow(SourceAddress::v4({192, 0, 2, 1}, 99), t));
    EXPECT_TRUE(l.lim.allow(SourceAddress::v4({192, 0, 2, 2}, 1), t));
    std::array<u8, 16> const v6{0x20, 0x01, 0x0d, 0xb8};
    EXPECT_TRUE(l.lim.allow(SourceAddress::v6(v6, 1), t));
}

// Many other addresses cannot reset an address's empty bucket for more than
// the burst: whether or not it is evicted, it gets at most `burst` more.
TEST(RateLimiterTest, FloodOfOtherAddressesBoundsTheVictimToOneBurst)
{
    Limiter l(RateLimiterConfig{.per_second = 20, .burst = 5, .sets = 16});
    MonoTime const t{ns_per_s};
    while (l.lim.allow(a, t)) {
    }
    for (u32 i = 0; i < 10'000; ++i) {
        (void)l.lim.allow(
            SourceAddress::v4(
                {10, static_cast<u8>(i >> 16U), static_cast<u8>(i >> 8U), static_cast<u8>(i)}, 1),
            t);
    }
    int allowed = 0;
    for (int i = 0; i < 20; ++i) {
        allowed += l.lim.allow(a, t) ? 1 : 0;
    }
    EXPECT_LE(allowed, 5);
}

} // namespace
} // namespace styx::session
