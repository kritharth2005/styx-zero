// Feature 2 §8.3 (A7): a thread with pending work and no progress for 5 s
// is reported stuck; idle threads and threads making progress never are.

#include "styx/engine/liveness.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"

#include <gtest/gtest.h>

#include <array>
#include <optional>

namespace styx::engine {
namespace {

MonoTime at_s(i64 s)
{
    return MonoTime{s * ns_per_s};
}

TEST(LivenessTest, ProgressIsNeverStuck)
{
    LivenessMonitor m(2);
    for (i64 s = 0; s < 60; ++s) {
        auto const beats = static_cast<u64>(s);
        std::array<ThreadSample, 2> const samples{
            {{.beats = beats, .pending = true}, {.beats = beats * 7, .pending = true}}};
        EXPECT_EQ(m.check(at_s(s), samples), std::nullopt) << s;
    }
}

TEST(LivenessTest, IdleIsNeverStuck)
{
    LivenessMonitor m(1);
    for (i64 s = 0; s < 60; ++s) {
        std::array<ThreadSample, 1> const samples{{{.beats = 5, .pending = false}}};
        EXPECT_EQ(m.check(at_s(s), samples), std::nullopt) << s;
    }
}

// An idle thread (heartbeat still for a minute) that is just being woken
// by new work is not stuck: the stall counts from the first sample that
// saw the work, not from the last heartbeat.
TEST(LivenessTest, WorkArrivingAfterALongIdleIsNotStuck)
{
    LivenessMonitor m(1);
    for (i64 s = 0; s < 60; ++s) {
        std::array<ThreadSample, 1> const idle{{{.beats = 5, .pending = false}}};
        ASSERT_EQ(m.check(at_s(s), idle), std::nullopt);
    }
    std::array<ThreadSample, 1> const woken{{{.beats = 5, .pending = true}}};
    EXPECT_EQ(m.check(at_s(60), woken), std::nullopt);
    std::array<ThreadSample, 1> const ran{{{.beats = 6, .pending = true}}};
    EXPECT_EQ(m.check(at_s(61), ran), std::nullopt);
}

// Wedged between samples at 10 s and 11 s: the 11 s sample still sees the
// last beats, so the stall starts there and is reported at 16 s, less than
// 6 s after the wedge (the M4 gate allows 7 s).
TEST(LivenessTest, WedgedThreadWithPendingWorkIsStuckWithin6s)
{
    LivenessMonitor m(3);
    std::optional<usize> stuck;
    i64 s = 0;
    for (; s <= 30 && !stuck; ++s) {
        u64 const w1 = s <= 11 ? static_cast<u64>(s) : 11; // wedges after the 11 s sample
        std::array<ThreadSample, 3> const samples{{{.beats = static_cast<u64>(s), .pending = true},
                                                   {.beats = w1, .pending = true},
                                                   {.beats = 3, .pending = false}}};
        stuck = m.check(at_s(s), samples);
    }
    ASSERT_EQ(stuck, usize{1});
    EXPECT_EQ(s - 1, 16);
}

// Pending work that goes away resets the stall.
TEST(LivenessTest, PendingThatClearsResetsTheStall)
{
    LivenessMonitor m(1);
    for (i64 s = 0; s < 40; ++s) {
        bool const pending = s % 4 != 0; // cleared at every 4th sample
        std::array<ThreadSample, 1> const samples{{{.beats = 9, .pending = pending}}};
        EXPECT_EQ(m.check(at_s(s), samples), std::nullopt) << s;
    }
}

// A late sample (control was slow) still measures real time.
TEST(LivenessTest, LateSamplesUseRealTime)
{
    LivenessMonitor m(1);
    std::array<ThreadSample, 1> const stalled{{{.beats = 1, .pending = true}}};
    EXPECT_EQ(m.check(at_s(0), stalled), std::nullopt);
    EXPECT_EQ(m.check(at_s(3), stalled), std::nullopt); // stalled since 0
    EXPECT_EQ(m.check(at_s(5), stalled), usize{0});
}

// A resume: the 7 s gap before the next sample is not a stall.
TEST(LivenessTest, RestartIgnoresTheGap)
{
    std::array<ThreadSample, 1> const stalled{{{.beats = 1, .pending = true}}};
    LivenessMonitor plain(1);
    EXPECT_EQ(plain.check(at_s(0), stalled), std::nullopt);
    EXPECT_EQ(plain.check(at_s(7), stalled), usize{0});
    LivenessMonitor m(1);
    EXPECT_EQ(m.check(at_s(0), stalled), std::nullopt);
    m.restart();
    EXPECT_EQ(m.check(at_s(7), stalled), std::nullopt);
    EXPECT_EQ(m.check(at_s(11), stalled), std::nullopt); // stalled since 7
    EXPECT_EQ(m.check(at_s(12), stalled), usize{0});
}

} // namespace
} // namespace styx::engine
