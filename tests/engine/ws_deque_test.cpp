// Feature 5 §4, §11.1: the work-stealing deque.
#include "styx/engine/ws_deque.hpp"

#include "styx/core/types.hpp"

#include <gtest/gtest.h>

#include <atomic>
#include <cstdlib>
#include <optional>
#include <random>
#include <thread>
#include <utility>
#include <vector>

namespace styx::engine {
namespace {

using Deque = WsDeque<u32>;

// The value, or abort: the test cannot go on without it.
template <typename T>
T must(std::optional<T> v)
{
    if (!v) {
        std::abort();
    }
    return std::move(*v);
}

TEST(WsDequeTest, OwnerTakesNewestThiefStealsOldest)
{
    auto d = must(Deque::create(8));
    EXPECT_EQ(d.capacity(), 8U);
    for (u32 i = 0; i < 4; ++i) {
        ASSERT_TRUE(d.push(i));
    }
    u32 v = 0;
    ASSERT_EQ(d.steal(v), Deque::Steal::taken);
    EXPECT_EQ(v, 0U);
    EXPECT_EQ(d.take(), std::optional<u32>(3));
    EXPECT_EQ(d.take(), std::optional<u32>(2));
    ASSERT_EQ(d.steal(v), Deque::Steal::taken);
    EXPECT_EQ(v, 1U);
    EXPECT_EQ(d.take(), std::nullopt);
    EXPECT_EQ(d.steal(v), Deque::Steal::empty);
    EXPECT_TRUE(d.looks_empty());
}

TEST(WsDequeTest, FullPushFailsAndWrapsAfterSteals)
{
    auto d = must(Deque::create(4));
    for (u32 i = 0; i < 4; ++i) {
        ASSERT_TRUE(d.push(i));
    }
    EXPECT_FALSE(d.push(99));
    for (u32 round = 0; round < 100; ++round) {
        u32 v = 0;
        ASSERT_EQ(d.steal(v), Deque::Steal::taken);
        EXPECT_EQ(v, round);
        ASSERT_TRUE(d.push(round + 4));
        EXPECT_FALSE(d.push(99));
    }
}

TEST(WsDequeTest, CapacityRoundsUpAndRejectsZero)
{
    EXPECT_EQ(must(Deque::create(5)).capacity(), 8U);
    EXPECT_FALSE(Deque::create(0).has_value());
}

// One owner pushing and taking, several thieves stealing: every element is
// taken exactly once (§11.1; run under TSan in CI).
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST(WsDequeTest, EveryElementTakenExactlyOnceUnderContention)
{
    constexpr u32 total = 200'000;
    constexpr int thieves = 3;
    auto d = must(Deque::create(64));
    std::vector<std::atomic<u8>> seen(total);
    std::atomic<bool> done{false};
    std::atomic<u64> dup{0};
    auto mark = [&](u32 v) {
        if (seen[v].fetch_add(1, std::memory_order_relaxed) != 0) {
            dup.fetch_add(1, std::memory_order_relaxed);
        }
    };
    std::vector<std::thread> ts;
    ts.reserve(thieves);
    for (int t = 0; t < thieves; ++t) {
        ts.emplace_back([&] {
            u32 v = 0;
            while (!done.load(std::memory_order_acquire) || !d.looks_empty()) {
                if (d.steal(v) == Deque::Steal::taken) {
                    mark(v);
                }
            }
        });
    }
    std::mt19937 rng(5); // NOLINT(cert-msc32-c,cert-msc51-cpp): fixed seed, reproducible
    u32 next = 0;
    while (next < total) {
        u32 const burst = static_cast<u32>(1 + (rng() % 48));
        for (u32 i = 0; i < burst && next < total; ++i) {
            if (d.push(next)) {
                ++next;
            } else if (auto v = d.take()) {
                mark(*v);
            }
        }
        for (u32 i = static_cast<u32>(rng() % 8); i > 0; --i) {
            if (auto v = d.take()) {
                mark(*v);
            }
        }
    }
    while (auto v = d.take()) {
        mark(*v);
    }
    done.store(true, std::memory_order_release);
    for (auto& t : ts) {
        t.join();
    }
    EXPECT_EQ(dup.load(), 0U);
    u32 missing = 0;
    for (auto const& s : seen) {
        missing += s.load() == 0 ? 1 : 0;
    }
    EXPECT_EQ(missing, 0U);
}

} // namespace
} // namespace styx::engine
