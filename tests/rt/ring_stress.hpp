#pragma once

// Shared stress harness for the ring tests (feature 2 M1 gate: under TSan,
// 4 producers, 10^7 items, no loss or duplication).
//
// Each item names its producer and its sequence number within that
// producer. The consumer checks that every producer's items arrive in
// order with no gap and no repeat, so a lost item, a duplicated one and a
// reordered one all fail. The consumer sleeps on a doorbell whenever the
// ring is empty and producers ring it only when their push found the ring
// empty, so a lost wakeup shows up as a poll timeout.

#include "styx/core/types.hpp"
#include "styx/rt/doorbell.hpp"
#include "styx/rt/push_result.hpp"

#include <poll.h>

#include <gtest/gtest.h>

#include <atomic>
#include <cstdlib>
#include <optional>
#include <thread>
#include <utility>
#include <vector>

namespace styx::rt::test {

// The value of a create() that must succeed in a test. Aborts otherwise.
template <typename R>
R must(std::optional<R> r)
{
    if (!r) {
        std::abort();
    }
    return std::move(*r);
}

struct Item {
    u32 producer = 0;
    u32 seq = 0;
};

// Long enough that only a lost wakeup reaches it, even under TSan.
inline constexpr int lost_wakeup_timeout_ms = 20'000;

struct StressState {
    Doorbell bell;
    std::atomic<u64> wakes{0};
    // Set when the consumer finishes or gives up, so producers spinning on
    // a full ring stop and a failure is reported instead of hanging join().
    std::atomic<bool> stop{false};
};

// One producer: pushes its `count` items in order, ringing the doorbell
// whenever a push found the ring empty.
template <typename Push>
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): named at the one call site
void produce(StressState& st, u32 producer, u32 count, Push& push)
{
    for (u32 i = 0; i < count; ++i) {
        PushResult r = push(producer, Item{.producer = producer, .seq = i});
        while (r == PushResult::full) {
            if (st.stop.load(std::memory_order_relaxed)) {
                return;
            }
            std::this_thread::yield();
            r = push(producer, Item{.producer = producer, .seq = i});
        }
        if (r == PushResult::pushed_was_empty) {
            st.bell.ring();
            st.wakes.fetch_add(1, std::memory_order_relaxed);
        }
    }
}

// Pops everything available, checking order. Returns false on a bad item.
template <typename Pop>
bool drain_ring(std::vector<u32>& next, u64& received, Pop& pop)
{
    Item it;
    while (pop(it)) {
        if (it.producer >= next.size() || it.seq != next[it.producer]) {
            ADD_FAILURE() << "producer " << it.producer << " item " << it.seq
                          << " out of order, lost or duplicated";
            return false;
        }
        ++next[it.producer];
        ++received;
    }
    return true;
}

// The consumer: drains, and sleeps on the doorbell when the ring is empty.
template <typename Pop, typename EmptyBeforeSleep>
void consume(StressState& st, std::vector<u32>& next, u64 total, Pop& pop,
             EmptyBeforeSleep& empty_before_sleep)
{
    u64 received = 0;
    while (received < total) {
        (void)st.bell.drain();
        if (!drain_ring(next, received, pop)) {
            return;
        }
        if (received == total || !empty_before_sleep()) {
            continue;
        }
        pollfd pfd{.fd = st.bell.fd(), .events = POLLIN, .revents = 0};
        if (::poll(&pfd, 1, lost_wakeup_timeout_ms) != 1) {
            ADD_FAILURE() << "lost wakeup: consumer slept with " << received << " of " << total
                          << " items received";
            return;
        }
    }
}

// `push(producer, item)` returns a PushResult; `pop(item)` returns bool;
// `empty_before_sleep()` returns bool.
template <typename Push, typename Pop, typename EmptyBeforeSleep>
void run_stress(u32 producers, u32 per_producer, Push push, Pop pop,
                EmptyBeforeSleep empty_before_sleep)
{
    auto bell = Doorbell::create();
    ASSERT_TRUE(bell.has_value());
    StressState st{.bell = std::move(*bell)};

    std::vector<std::thread> threads;
    threads.reserve(producers);
    for (u32 p = 0; p < producers; ++p) {
        threads.emplace_back([&, p] { produce(st, p, per_producer, push); });
    }
    std::vector<u32> next(producers, 0);
    consume(st, next, u64{producers} * per_producer, pop, empty_before_sleep);
    st.stop.store(true, std::memory_order_relaxed);
    for (auto& t : threads) {
        t.join();
    }

    for (u32 p = 0; p < producers; ++p) {
        EXPECT_EQ(next[p], per_producer) << "producer " << p;
    }
    Item extra;
    EXPECT_FALSE(pop(extra)) << "duplicate after the last item";
    EXPECT_GT(st.wakes.load(), 0U);
}

} // namespace styx::rt::test
