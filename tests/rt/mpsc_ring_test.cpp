#include "styx/rt/mpsc_ring.hpp"

#include "ring_stress.hpp"
#include "styx/core/types.hpp"
#include "styx/rt/push_result.hpp"

#include <gtest/gtest.h>

#include <thread>

#include <atomic>

#include <array>
#include <span>
#include <utility>

namespace styx::rt {
namespace {

using test::Item;

TEST(MpscRingTest, RoundsCapacityUpToAPowerOfTwo)
{
    auto r = test::must(MpscRing<u32>::create(3000));
    EXPECT_EQ(r.capacity(), 4096U);
}

TEST(MpscRingTest, FifoUntilFullThenRefuses)
{
    auto r = test::must(MpscRing<u32>::create(8));
    for (u32 i = 0; i < 8; ++i) {
        EXPECT_TRUE(r.try_push(i));
    }
    EXPECT_FALSE(r.try_push(99));
    EXPECT_EQ(r.try_push_notify(99), PushResult::full);
    u32 v = 0;
    for (u32 i = 0; i < 8; ++i) {
        ASSERT_TRUE(r.try_pop(v));
        EXPECT_EQ(v, i);
    }
    EXPECT_FALSE(r.try_pop(v));
}

// Feature 2 §8.3: the liveness check asks, from another thread, whether
// a consumer has work waiting.
TEST(MpscRingTest, HasPendingFollowsPushesAndPops)
{
    auto r = test::must(MpscRing<u32>::create(4));
    EXPECT_FALSE(r.has_pending());
    ASSERT_TRUE(r.try_push(1));
    EXPECT_TRUE(r.has_pending());
    ASSERT_TRUE(r.try_push(2));
    u32 v = 0;
    ASSERT_TRUE(r.try_pop(v));
    EXPECT_TRUE(r.has_pending());
    ASSERT_TRUE(r.try_pop(v));
    EXPECT_FALSE(r.has_pending());
    for (u32 i = 0; i < 4; ++i) { // full, after wrapping
        ASSERT_TRUE(r.try_push(i));
    }
    EXPECT_TRUE(r.has_pending());
}

// An observer thread may call has_pending while both ends run (TSan).
TEST(MpscRingTest, HasPendingIsSafeFromAThirdThread)
{
    auto r = test::must(MpscRing<u32>::create(64));
    constexpr u32 n = 100'000;
    std::atomic<bool> done{false};
    std::thread observer([&] {
        while (!done.load(std::memory_order_relaxed)) {
            (void)r.has_pending();
        }
    });
    std::thread producer([&] {
        for (u32 i = 0; i < n;) {
            i += r.try_push(i) ? 1 : 0;
        }
    });
    u32 v = 0;
    for (u32 got = 0; got < n;) {
        if (r.try_pop(v)) {
            EXPECT_EQ(v, got);
            ++got;
        }
    }
    producer.join();
    done.store(true, std::memory_order_relaxed);
    observer.join();
    EXPECT_FALSE(r.has_pending());
}

TEST(MpscRingTest, ReportsTheWakeupWhenTheConsumerWaits)
{
    auto r = test::must(MpscRing<u32>::create(8));
    EXPECT_TRUE(r.empty_before_sleep());
    EXPECT_EQ(r.try_push_notify(1), PushResult::pushed_wake);
    EXPECT_EQ(r.try_push_notify(2), PushResult::pushed);
    EXPECT_FALSE(r.empty_before_sleep());
    u32 v = 0;
    ASSERT_TRUE(r.try_pop(v));
    ASSERT_TRUE(r.try_pop(v));
    EXPECT_TRUE(r.empty_before_sleep());
    EXPECT_EQ(r.try_push_notify(3), PushResult::pushed_wake);
}

// A consumer that drained the ring but did not announce a sleep is still
// running and will look again: no bell, no system call.
TEST(MpscRingTest, BusyConsumerIsNotRung)
{
    auto r = test::must(MpscRing<u32>::create(8));
    EXPECT_EQ(r.try_push_notify(1), PushResult::pushed_wake); // new ring: consumer waits
    u32 v = 0;
    ASSERT_TRUE(r.try_pop(v));
    EXPECT_EQ(r.try_push_notify(2), PushResult::pushed); // drained, but not asleep
    ASSERT_TRUE(r.try_pop(v));
    EXPECT_TRUE(r.empty_before_sleep());
    EXPECT_EQ(r.try_push_notify(3), PushResult::pushed_wake);
}

TEST(MpscRingTest, WrapsAroundManyTimes)
{
    auto r = test::must(MpscRing<u32>::create(4));
    u32 v = 0;
    for (u32 i = 0; i < 1000; ++i) {
        ASSERT_TRUE(r.try_push(i));
        ASSERT_TRUE(r.try_pop(v));
        EXPECT_EQ(v, i);
    }
}

TEST(MpscRingTest, PopBatchTakesWhatIsThere)
{
    auto r = test::must(MpscRing<u32>::create(16));
    for (u32 i = 0; i < 5; ++i) {
        ASSERT_TRUE(r.try_push(i));
    }
    std::array<u32, 4> out{};
    EXPECT_EQ(r.pop_batch(std::span{out}), 4U);
    EXPECT_EQ(out, (std::array<u32, 4>{0, 1, 2, 3}));
    EXPECT_EQ(r.pop_batch(std::span{out}), 1U);
    EXPECT_EQ(out[0], 4U);
}

TEST(MpscRingTest, MovesWithItsContents)
{
    auto r = test::must(MpscRing<u32>::create(4));
    ASSERT_TRUE(r.try_push(7));
    MpscRing<u32> moved(std::move(r));
    u32 v = 0;
    ASSERT_TRUE(moved.try_pop(v));
    EXPECT_EQ(v, 7U);
}

// The M1 gate: 4 producers, 10^7 items in total, into a small ring so it
// is often full and often empty; the consumer sleeps on a doorbell.
TEST(MpscRingStress, FourProducersTenMillionItemsWithDoorbell)
{
    auto r = test::must(MpscRing<Item>::create(1024));
    test::run_stress(
        4, 2'500'000, [&](u32 /*producer*/, Item const& it) { return r.try_push_notify(it); },
        [&](Item& it) { return r.try_pop(it); }, [&] { return r.empty_before_sleep(); });
}

} // namespace
} // namespace styx::rt
