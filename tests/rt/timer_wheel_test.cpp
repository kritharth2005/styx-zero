#include "styx/rt/timer_wheel.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <sstream>
#include <utility>
#include <vector>

// Set by tests/CMakeLists.txt in the release preset only (Release, no
// sanitizer), where the M2 gate's time limit applies.
#ifndef STYX_TIMING_GATE
#define STYX_TIMING_GATE 0 // NOLINT(cppcoreguidelines-macro-usage)
#endif

namespace styx::rt {
namespace {

constexpr i64 tick = timer_tick_ns;
constexpr i64 hour_ns = 3600 * ns_per_s;

// The tick a deadline rounds up to.
i64 ceil_tick(MonoTime t)
{
    return t.ns <= 0 ? 0 : ((t.ns - 1) / tick) + 1;
}

struct Fired {
    usize id;
    MonoTime now;
};

// A test timer that records when it fired.
struct Probe {
    usize id = 0;
    std::vector<Fired>* log = nullptr;
    Timer timer{&on_fire, this};

    static void on_fire(void* ctx, MonoTime now) noexcept
    {
        auto* p = static_cast<Probe*>(ctx);
        p->log->push_back(Fired{.id = p->id, .now = now});
    }
};

// Built in place and never resized: a Probe cannot move (its Timer is
// linked into the wheel).
std::unique_ptr<std::vector<Probe>> make_probes(usize n, std::vector<Fired>& log)
{
    auto probes = std::make_unique<std::vector<Probe>>(n);
    for (usize i = 0; i < n; ++i) {
        (*probes)[i].id = i;
        (*probes)[i].log = &log;
    }
    return probes;
}

TEST(TimerWheelTest, FiresAtTheFirstTickAtOrAfterTheDeadline)
{
    std::vector<Fired> log;
    auto p = make_probes(1, log);
    TimerWheel w(MonoTime{0});
    MonoTime const deadline{(10 * tick) + 1}; // rounds up to tick 11
    w.start((*p)[0].timer, deadline);
    EXPECT_TRUE((*p)[0].timer.armed());
    EXPECT_EQ(w.next_event(), MonoTime{11 * tick});
    w.advance(MonoTime{(11 * tick) - 1});
    EXPECT_TRUE(log.empty());
    w.advance(MonoTime{11 * tick});
    ASSERT_EQ(log.size(), 1U);
    EXPECT_FALSE((*p)[0].timer.armed());
    EXPECT_GE(log[0].now, deadline);
    EXPECT_FALSE(w.next_event().has_value());
    EXPECT_EQ(w.armed(), 0U);
}

TEST(TimerWheelTest, DeadlineOnATickFiresOnThatTick)
{
    std::vector<Fired> log;
    auto p = make_probes(1, log);
    TimerWheel w(MonoTime{0});
    w.start((*p)[0].timer, MonoTime{5 * tick});
    w.advance(MonoTime{5 * tick});
    EXPECT_EQ(log.size(), 1U);
}

TEST(TimerWheelTest, PastDeadlineFiresAtTheNextTick)
{
    std::vector<Fired> log;
    auto p = make_probes(1, log);
    TimerWheel w(MonoTime{(100 * tick) + 5});
    w.start((*p)[0].timer, MonoTime{3 * tick});
    w.advance(MonoTime{(100 * tick) + 6});
    EXPECT_TRUE(log.empty()); // same tick: not yet
    w.advance(MonoTime{101 * tick});
    EXPECT_EQ(log.size(), 1U);
}

TEST(TimerWheelTest, CancelAndRestart)
{
    std::vector<Fired> log;
    auto p = make_probes(2, log);
    TimerWheel w(MonoTime{0});
    w.start((*p)[0].timer, MonoTime{1000 * tick});
    w.start((*p)[1].timer, MonoTime{1000 * tick});
    w.cancel((*p)[0].timer);
    w.cancel((*p)[0].timer); // a no-op
    EXPECT_FALSE((*p)[0].timer.armed());
    w.start((*p)[1].timer, MonoTime{2000 * tick}); // re-arm moves it
    EXPECT_EQ(w.armed(), 1U);
    w.advance(MonoTime{1999 * tick});
    EXPECT_TRUE(log.empty());
    w.advance(MonoTime{2000 * tick});
    ASSERT_EQ(log.size(), 1U);
    EXPECT_EQ(log[0].id, 1U);
}

TEST(TimerWheelTest, CascadesFromEveryLevel)
{
    std::vector<Fired> log;
    std::array<i64, 5> const delays{200, 300, 70'000, 20'000'000, 4'000'000'000};
    auto p = make_probes(delays.size(), log);
    TimerWheel w(MonoTime{12345});
    for (usize i = 0; i < delays.size(); ++i) {
        w.start((*p)[i].timer, MonoTime{12345 + (delays.at(i) * tick)});
    }
    for (usize i = 0; i < delays.size(); ++i) {
        MonoTime const due{12345 + (delays.at(i) * tick)};
        w.advance(due + (-1 - tick)); // one tick and a nanosecond early
        EXPECT_EQ(log.size(), i) << i;
        w.advance(due + tick); // late by at most one tick
        ASSERT_EQ(log.size(), i + 1) << i;
        EXPECT_EQ(log[i].id, i);
    }
}

TEST(TimerWheelTest, NextEventIsNeverAfterTheEarliestTimer)
{
    std::vector<Fired> log;
    auto p = make_probes(1, log);
    TimerWheel w(MonoTime{0});
    MonoTime const deadline{(70'000 * tick) + 17};
    w.start((*p)[0].timer, deadline);
    // Follow next_event() as the control thread would with its timerfd:
    // a few cascade wake-ups, then the firing.
    int wakeups = 0;
    while (log.empty()) {
        std::optional<MonoTime> const next = w.next_event();
        ASSERT_TRUE(next.has_value());
        MonoTime const at = next.value_or(MonoTime{});
        EXPECT_LE(at.ns, ((deadline.ns / tick) + 1) * tick);
        w.advance(at);
        ++wakeups;
    }
    EXPECT_LE(wakeups, 4); // at most one per level
    EXPECT_GE(log[0].now, deadline);
}

TEST(TimerWheelTest, CallbacksMayStartAndCancelTimers)
{
    struct Ctx {
        TimerWheel* w = nullptr;
        Timer* other = nullptr;
        Timer* self = nullptr;
        int fired = 0;
    };
    Ctx ctx;
    auto const rearm_and_cancel = [](void* c, MonoTime now) noexcept {
        auto* x = static_cast<Ctx*>(c);
        ++x->fired;
        x->w->cancel(*x->other); // due in the same tick
        if (x->fired < 3) {
            x->w->start(*x->self, now + tick);
        }
    };
    std::vector<Fired> log;
    auto p = make_probes(1, log);
    TimerWheel w(MonoTime{0});
    Timer self(rearm_and_cancel, &ctx);
    ctx.w = &w;
    ctx.other = &(*p)[0].timer;
    ctx.self = &self;
    w.start(self, MonoTime{10 * tick});
    w.start((*p)[0].timer, MonoTime{10 * tick});
    w.advance(MonoTime{10 * tick});
    EXPECT_EQ(ctx.fired, 1);
    EXPECT_TRUE(log.empty()); // cancelled by the callback before its turn
    EXPECT_TRUE(self.armed());
    // Fires at tick 11 and re-arms from advance's `now`, tick 100: for 101.
    w.advance(MonoTime{100 * tick});
    EXPECT_EQ(ctx.fired, 2);
    EXPECT_EQ(self.deadline(), MonoTime{101 * tick});
    w.advance(MonoTime{101 * tick});
    EXPECT_EQ(ctx.fired, 3);
    EXPECT_FALSE(self.armed());
}

TEST(TimerWheelTest, ReportsATimeJumpBeforeFiring)
{
    struct Ctx {
        std::vector<Fired>* log = nullptr;
        std::vector<i64> jumps;
        usize fired_before_jump = 0;
    };
    std::vector<Fired> log;
    Ctx ctx{.log = &log, .jumps = {}, .fired_before_jump = 0};
    auto const on_jump = [](void* c, TimeJump j) noexcept {
        auto* x = static_cast<Ctx*>(c);
        x->jumps.push_back(j.elapsed_ns);
        x->fired_before_jump = x->log->size();
    };
    auto p = make_probes(1, log);
    TimerWheel w(MonoTime{0}, on_jump, &ctx);
    w.start((*p)[0].timer, MonoTime{ns_per_s});
    w.advance(MonoTime{time_jump_ns}); // exactly 5 s: not a jump
    EXPECT_TRUE(ctx.jumps.empty());
    EXPECT_EQ(log.size(), 1U);
    w.start((*p)[0].timer, MonoTime{time_jump_ns + ns_per_s});
    w.advance(MonoTime{(2 * time_jump_ns) + 1});
    ASSERT_EQ(ctx.jumps.size(), 1U);
    EXPECT_EQ(ctx.jumps[0], time_jump_ns + 1);
    EXPECT_EQ(ctx.fired_before_jump, 1U); // the second firing came after it
    EXPECT_EQ(log.size(), 2U);
}

TEST(TimerWheelTest, DestructionDisarmsTimers)
{
    std::vector<Fired> log;
    auto p = make_probes(1, log);
    {
        TimerWheel w(MonoTime{0});
        w.start((*p)[0].timer, MonoTime{hour_ns});
    }
    EXPECT_FALSE((*p)[0].timer.armed());
}

TEST(TimerWheelDeathTest, DelayBeyondTheRangeAborts)
{
    GTEST_FLAG_SET(death_test_style, "threadsafe");
    std::vector<Fired> log;
    auto p = make_probes(1, log);
    TimerWheel w(MonoTime{0});
    w.start((*p)[0].timer, MonoTime{timer_max_delay_ns}); // the longest allowed
    w.cancel((*p)[0].timer);
    EXPECT_DEATH(w.start((*p)[0].timer, MonoTime{timer_max_delay_ns + 1}),
                 "deadline - now_ <= timer_max_delay_ns");
}

TEST(TimerWheelDeathTest, DestroyingAnArmedTimerAborts)
{
    GTEST_FLAG_SET(death_test_style, "threadsafe");
    EXPECT_DEATH(
        {
            std::vector<Fired> log;
            TimerWheel w(MonoTime{0});
            auto p = std::make_unique<Probe>();
            p->log = &log;
            w.start(p->timer, MonoTime{tick});
            p.reset();
        },
        "!armed\\(\\)");
}

// M2 gate: 10^6 random start, cancel and advance operations against a
// reference model (a sorted multimap of due ticks). Every firing must be
// exactly the model's: never early, late by at most one tick, in tick
// order.
TEST(TimerWheelProperty, MatchesASortedMultimapModel)
{
    constexpr usize timers = 1000;
    constexpr int ops = 1'000'000;
    std::mt19937_64 rng(0x5717'0002); // NOLINT(cert-msc32-c,cert-msc51-cpp): reproducible
    std::vector<Fired> log;
    auto p = make_probes(timers, log);
    MonoTime now{(i64{1} << 40) + 12345}; // not tick-aligned
    TimerWheel w(now);

    std::multimap<i64, usize> model;             // due tick -> id
    std::vector<std::optional<i64>> due(timers); // id -> due tick
    std::vector<MonoTime> deadline(timers);

    auto const model_cancel = [&](usize id) {
        if (!due[id]) {
            return;
        }
        auto [lo, hi] = model.equal_range(*due[id]);
        for (auto it = lo; it != hi; ++it) {
            if (it->second == id) {
                model.erase(it);
                break;
            }
        }
        due[id].reset();
    };
    // Delays of every scale: within one tick, within each level's range,
    // and some already past.
    auto const random_delay = [&]() -> i64 {
        switch (rng() % 8) {
        case 0:
            return -static_cast<i64>(rng() % (i64{3} * tick)); // past
        case 1:
            return static_cast<i64>(rng() % tick);
        case 2:
        case 3:
            return static_cast<i64>(rng() % (256 * tick));
        case 4:
            return static_cast<i64>(rng() % (65'536 * tick));
        case 5:
            return static_cast<i64>(rng() % (i64{1} << 24) * tick);
        case 6:
            return static_cast<i64>(rng() % (8 * hour_ns));
        default:
            return static_cast<i64>(rng() % (i64{30} * ns_per_s));
        }
    };
    auto const random_step = [&]() -> i64 {
        switch (rng() % 16) {
        case 0:
            return static_cast<i64>(rng() % (2 * hour_ns)); // a suspend
        case 1:
        case 2:
            return static_cast<i64>(rng() % (300 * tick));
        default:
            return static_cast<i64>(rng() % (3 * tick));
        }
    };

    usize fired_total = 0;
    for (int op = 0; op < ops; ++op) {
        u64 const kind = rng() % 10;
        if (kind < 5) {
            auto const id = static_cast<usize>(rng() % timers);
            MonoTime const d = now + random_delay();
            model_cancel(id);
            i64 const wheel_tick = w.now().ns / tick;
            i64 const t = std::max(ceil_tick(d), wheel_tick + 1);
            model.emplace(t, id);
            due[id] = t;
            deadline[id] = d;
            w.start((*p)[id].timer, d);
        } else if (kind < 7) {
            auto const id = static_cast<usize>(rng() % timers);
            model_cancel(id);
            w.cancel((*p)[id].timer);
        } else {
            now = now + random_step();
            log.clear();
            w.advance(now);
            i64 const target = now.ns / tick;
            // What the model says fires, in tick order.
            std::vector<std::pair<i64, usize>> expected;
            while (!model.empty() && model.begin()->first <= target) {
                expected.emplace_back(*model.begin());
                due[model.begin()->second].reset();
                model.erase(model.begin());
            }
            ASSERT_EQ(log.size(), expected.size()) << "op " << op;
            std::vector<usize> got_ids;
            std::vector<usize> want_ids;
            i64 last_tick = 0;
            for (usize i = 0; i < log.size(); ++i) {
                usize const id = log[i].id;
                ASSERT_EQ(log[i].now, now);
                ASSERT_FALSE((*p)[id].timer.armed());
                // Never early.
                ASSERT_GE(log[i].now, deadline[id]) << "op " << op;
                // Tick order within one advance.
                i64 const t = expected[i].first;
                ASSERT_GE(t, last_tick);
                last_tick = t;
                got_ids.push_back(id);
                want_ids.push_back(expected[i].second);
            }
            std::ranges::sort(got_ids);
            std::ranges::sort(want_ids);
            ASSERT_EQ(got_ids, want_ids) << "op " << op;
            fired_total += log.size();
        }
        // Late by at most one tick: nothing in the model is overdue.
        ASSERT_TRUE(model.empty() || model.begin()->first > w.now().ns / tick);
        ASSERT_EQ(w.armed(), model.size());
    }
    EXPECT_GT(fired_total, usize{100'000});
    for (usize i = 0; i < timers; ++i) {
        w.cancel((*p)[i].timer);
    }
}

// M2 gate: 100,000 timers spread over 8 hours, then one advance across all
// of it (a suspend). In the release preset it must take under 10 ms.
TEST(TimerWheelJump, HundredThousandTimersAcrossEightHours)
{
    constexpr usize n = 100'000;
    std::mt19937_64 rng(8); // NOLINT(cert-msc32-c,cert-msc51-cpp): reproducible
    std::vector<Fired> log;
    log.reserve(n);
    auto p = make_probes(n, log);
    MonoTime const start{ns_per_s};
    TimerWheel w(start);
    for (usize i = 0; i < n; ++i) {
        w.start((*p)[i].timer, start + static_cast<i64>(rng() % (8 * hour_ns)));
    }
    MonoTime const end = start + (8 * hour_ns) + tick;
    auto const t0 = std::chrono::steady_clock::now();
    w.advance(end);
    auto const t1 = std::chrono::steady_clock::now();
    auto const took = std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0);
    ASSERT_EQ(log.size(), n);
    EXPECT_EQ(w.armed(), 0U);
    // The total is the gate; ns per timer is the figure to compare across
    // machines (decision 0021). If the gate flakes on a slow runner, bound
    // the per-timer cost instead of raising the limit.
    double const per_timer_ns = static_cast<double>(took.count()) / static_cast<double>(n);
    std::ostringstream report;
    report << std::fixed << std::setprecision(1)
           << "advance: " << static_cast<double>(took.count()) / 1e6 << " ms total, "
           << per_timer_ns << " ns per timer (" << n << " timers)";
    std::cout << "[ report   ] " << report.str() << '\n';
    RecordProperty("advance_us", static_cast<int>(took.count() / 1000));
    RecordProperty("advance_ns_per_timer", static_cast<int>(std::lround(per_timer_ns)));
    if (STYX_TIMING_GATE) {
        EXPECT_LT(took, std::chrono::milliseconds(10)) << report.str();
    }
}

} // namespace
} // namespace styx::rt
