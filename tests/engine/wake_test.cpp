// Feature 3 §11.2: the wake-bit protocol (§6.2, styx/engine/wake.hpp) under
// real concurrency. Two worker threads move a peer's activity ticks as
// fast as they can, through touch_activity, the code the worker runs;
// control arms each bit again as soon as the last arming resolved, through
// arm_wake, the code the driver runs. Every arming must resolve exactly
// once: by one worker's Activity event, or by control's re-check. Never
// both, never neither. Run under TSan by the tsan preset.
//
// The second test keeps each worker's event ring full most of the time, so
// a taken bit often cannot be reported and is given back (§6.2: "ring
// full: re-arm, retry at next tick change").

#include "styx/core/types.hpp"
#include "styx/engine/shared.hpp"
#include "styx/engine/wake.hpp"
#include "styx/lifecycle/automaton.hpp"
#include "styx/rt/spsc_ring.hpp"

#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <thread>
#include <utility>
#include <vector>

namespace styx::engine {
namespace {

constexpr usize workers = 2;
constexpr std::array<u8, 2> bits{lifecycle::wake_rx, lifecycle::wake_tx};

struct Counts {
    u64 armed = 0;
    u64 by_event = 0;
    u64 by_recheck = 0;
    u64 duplicate = 0;  // an event for a bit with no arming outstanding
    u64 unresolved = 0; // armings still outstanding at the end
    u64 give_backs = 0; // worker pushes that found the ring full
};

class WakeHarness { // NOLINT(clang-analyzer-optin.performance.Padding): a test harness
public:
    explicit WakeHarness(bool force_full)
        : force_full_(force_full)
    {
        rings_.reserve(workers);
        for (usize i = 0; i < workers; ++i) {
            auto r = rt::SpscRing<WorkerEvent>::create(4);
            if (!r) {
                ADD_FAILURE() << "ring allocation failed";
                std::abort();
            }
            rings_.push_back(std::move(*r));
        }
    }

    Counts run(u64 target_armings)
    {
        std::array<std::thread, workers> threads;
        for (usize i = 0; i < workers; ++i) {
            threads.at(i) = std::thread([this, i] { worker(i); });
        }
        control(target_armings);
        // Every arming outstanding must still resolve once the workers
        // stop filling their rings: keep them running until it has.
        filling_.store(false, std::memory_order_relaxed);
        auto const until = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while ((outstanding_.at(0) || outstanding_.at(1)) &&
               std::chrono::steady_clock::now() < until) {
            drain();
        }
        stop_.store(true, std::memory_order_relaxed);
        for (auto& t : threads) {
            t.join();
        }
        drain(); // anything left now is a duplicate
        for (bool const o : outstanding_) {
            c_.unresolved += o ? 1 : 0;
        }
        for (auto const& g : give_backs_) {
            c_.give_backs += g.load(std::memory_order_relaxed);
        }
        EXPECT_EQ(act_.wake.load(), 0) << "a bit is still armed with nothing outstanding";
        return c_;
    }

private:
    void worker(usize i)
    {
        rt::SpscRing<WorkerEvent>& ring = rings_.at(i);
        u32 x = 0x9E3779B9U * static_cast<u32>(i + 1);
        u64 n = 0;
        while (!stop_.load(std::memory_order_relaxed)) {
            // Fill the ring now and then, so a later push finds it full.
            if (force_full_ && filling_.load(std::memory_order_relaxed) && (++n % 64) == 0) {
                while (ring.try_push(WorkerEvent{.kind = WorkerEventKind::pool_exhausted})) {
                }
            }
            x ^= x << 13U;
            x ^= x >> 17U;
            x ^= x << 5U;
            // A fresh tick each time, so every touch is a change.
            u32 const tick = clock_.fetch_add(1, std::memory_order_relaxed) + 1;
            std::atomic<u32>* field = &act_.last_data_tx;
            u8 bit = lifecycle::wake_tx;
            switch (x % 3) {
            case 0:
                field = &act_.last_rx;
                bit = lifecycle::wake_rx;
                break;
            case 1:
                field = &act_.last_data_rx;
                bit = lifecycle::wake_rx;
                break;
            default:
                break;
            }
            touch_activity(*field, act_.wake, tick, bit, [&]() noexcept {
                if (ring.try_push(WorkerEvent{.kind = WorkerEventKind::activity, .detail = bit})) {
                    return true;
                }
                give_backs_.at(i).fetch_add(1, std::memory_order_relaxed);
                return false;
            });
        }
    }

    void control(u64 target)
    {
        // A lost edge leaves its bit outstanding for good: stop arming
        // after a while instead of hanging, and let run() report it.
        auto const until = std::chrono::steady_clock::now() + std::chrono::seconds(60);
        u64 round = 0;
        while (c_.armed < target) {
            if ((round & 0xfffU) == 0 && std::chrono::steady_clock::now() > until) {
                return;
            }
            // With the rings forced full, drain only now and then, so the
            // workers find them full.
            if (!force_full_ || (round % 32) == 0) {
                drain();
            }
            ++round;
            for (usize b = 0; b < bits.size(); ++b) {
                if (outstanding_.at(b)) {
                    continue;
                }
                WakeSeen const seen = read_wake_ticks(act_);
                // Every fourth arming waits for the ticks to move first,
                // so the edge has passed before the bit is set and the
                // re-check has something to catch.
                if ((c_.armed % 4) == 3) {
                    u32 const t0 = clock_.load(std::memory_order_relaxed);
                    while (clock_.load(std::memory_order_relaxed) - t0 < 4) {
                    }
                }
                outstanding_.at(b) = true;
                ++c_.armed;
                u8 const passed = arm_wake(act_, bits.at(b), seen);
                EXPECT_EQ(passed & ~bits.at(b), 0);
                if ((passed & bits.at(b)) != 0) {
                    outstanding_.at(b) = false;
                    ++c_.by_recheck;
                }
            }
        }
    }

    void drain()
    {
        for (auto& r : rings_) {
            WorkerEvent e;
            while (r.try_pop(e)) {
                if (e.kind != WorkerEventKind::activity) {
                    continue; // filler
                }
                for (usize b = 0; b < bits.size(); ++b) {
                    if ((e.detail & bits.at(b)) == 0) {
                        continue;
                    }
                    if (outstanding_.at(b)) {
                        outstanding_.at(b) = false;
                        ++c_.by_event;
                    } else {
                        ++c_.duplicate;
                    }
                }
            }
        }
    }

    bool const force_full_;
    PeerActivity act_;
    std::vector<rt::SpscRing<WorkerEvent>> rings_;
    std::atomic<u32> clock_{0};
    std::atomic<bool> stop_{false};
    std::atomic<bool> filling_{true};
    std::array<std::atomic<u64>, workers> give_backs_{};
    // Control's view (control thread only).
    std::array<bool, bits.size()> outstanding_{};
    Counts c_;
};

TEST(WakeBits, EveryArmedEdgeResolvesExactlyOnce)
{
    WakeHarness h(false);
    Counts const c = h.run(100'000);
    EXPECT_EQ(c.duplicate, 0U);
    EXPECT_EQ(c.unresolved, 0U);
    EXPECT_EQ(c.by_event + c.by_recheck, c.armed);
    // Both ways of resolving were exercised.
    EXPECT_GT(c.by_event, 0U);
    EXPECT_GT(c.by_recheck, 0U);
}

TEST(WakeBits, AFullEventRingGivesTheBitBackAndLosesNoEdge)
{
    WakeHarness h(true);
    Counts const c = h.run(20'000);
    EXPECT_EQ(c.duplicate, 0U);
    EXPECT_EQ(c.unresolved, 0U);
    EXPECT_EQ(c.by_event + c.by_recheck, c.armed);
    EXPECT_GT(c.give_backs, 0U) << "the ring was never full when a bit was taken";
    EXPECT_GT(c.by_event, 0U);
}

} // namespace
} // namespace styx::engine
