// §6.2: the RFC 6479 replay window, and §6.1's split between the read-only
// pre-check (step 5) and the authoritative check-and-set (step 7).
//
// TestReplay below is ported case for case from wireguard-go's
// replay/replay_test.go (golang.zx2c4.com/wireguard
// v0.0.0-20261024220952-b3bc704ef0ee, the version tools/xcheck pins), which is
// itself ported from the Linux kernel's counter self-test. Its window size
// (ringBlocks - 1) * 64 = 8128 and limit 2^64 - 2^13 - 1 equal Styx's
// (proto::replay_window, proto::reject_after_messages).
#include "styx/session/replay.hpp"

#include "styx/core/types.hpp"
#include "styx/proto/constants.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <random>
#include <thread>
#include <vector>

namespace styx::session {
namespace {

constexpr u64 window = proto::replay_window;
constexpr u64 reject = proto::reject_after_messages;
static_assert(window == 8128);
static_assert(reject == 0xFFFF'FFFF'FFFF'DFFFULL);

struct Runner {
    ReplayWindow w;
    int n = 0;
    void t(u64 counter, bool expected)
    {
        ++n;
        // The pre-check must predict the authoritative answer, and must not
        // change anything itself.
        bool const pre = w.may_accept(counter);
        bool const pre_again = w.may_accept(counter);
        EXPECT_EQ(pre, pre_again) << "case " << n;
        EXPECT_EQ(pre, expected) << "pre-check, case " << n << ", counter " << counter;
        EXPECT_EQ(w.check_and_set(counter), expected) << "case " << n << ", counter " << counter;
    }
};

TEST(ReplayTest, PortedWireGuardCases)
{
    constexpr u64 t_lim = window + 1;
    Runner r;
    r.t(0, true);                          /*  1 */
    r.t(1, true);                          /*  2 */
    r.t(1, false);                         /*  3 */
    r.t(9, true);                          /*  4 */
    r.t(8, true);                          /*  5 */
    r.t(7, true);                          /*  6 */
    r.t(7, false);                         /*  7 */
    r.t(t_lim, true);                      /*  8 */
    r.t(t_lim - 1, true);                  /*  9 */
    r.t(t_lim - 1, false);                 /* 10 */
    r.t(t_lim - 2, true);                  /* 11 */
    r.t(2, true);                          /* 12 */
    r.t(2, false);                         /* 13 */
    r.t(t_lim + 16, true);                 /* 14 */
    r.t(3, false);                         /* 15 */
    r.t(t_lim + 16, false);                /* 16 */
    r.t(t_lim * 4, true);                  /* 17 */
    r.t((t_lim * 4) - (t_lim - 1), true);  /* 18 */
    r.t(10, false);                        /* 19 */
    r.t((t_lim * 4) - t_lim, false);       /* 20 */
    r.t((t_lim * 4) - (t_lim + 1), false); /* 21 */
    r.t((t_lim * 4) - (t_lim - 2), true);  /* 22 */
    r.t((t_lim * 4) + 1 - t_lim, false);   /* 23 */
    r.t(0, false);                         /* 24 */
    r.t(reject, false);                    /* 25 */
    r.t(reject - 1, true);                 /* 26 */
    r.t(reject, false);                    /* 27 */
    r.t(reject - 1, false);                /* 28 */
    r.t(reject - 2, true);                 /* 29 */
    r.t(reject + 1, false);                /* 30 */
    r.t(reject + 2, false);                /* 31 */
    r.t(reject - 2, false);                /* 32 */
    r.t(reject - 3, true);                 /* 33 */
    r.t(0, false);                         /* 34 */
}

TEST(ReplayTest, PortedBulkCases)
{
    {
        Runner r; // bulk test 1
        for (u64 i = 1; i <= window; ++i) {
            r.t(i, true);
        }
        r.t(0, true);
        r.t(0, false);
    }
    {
        Runner r; // bulk test 2
        for (u64 i = 2; i <= window + 1; ++i) {
            r.t(i, true);
        }
        r.t(1, true);
        r.t(0, false);
    }
    {
        Runner r; // bulk test 3
        for (u64 i = window + 1; i > 0; --i) {
            r.t(i, true);
        }
    }
    {
        Runner r; // bulk test 4
        for (u64 i = window + 2; i > 1; --i) {
            r.t(i, true);
        }
        r.t(0, false);
    }
    {
        Runner r; // bulk test 5
        for (u64 i = window; i > 0; --i) {
            r.t(i, true);
        }
        r.t(window + 1, true);
        r.t(0, false);
    }
    {
        Runner r; // bulk test 6
        for (u64 i = window; i > 0; --i) {
            r.t(i, true);
        }
        r.t(0, true);
        r.t(window + 1, true);
    }
}

// §6.2: reordering of several hundred packets (parallel decryption and
// batching) is absorbed: a shuffled block of 4096 counters is all accepted
// once, and every replay of it is rejected.
TEST(ReplayTest, ReorderedBlockWithinTheWindowIsAcceptedOnce)
{
    ReplayWindow w;
    std::vector<u64> c(4096);
    for (usize i = 0; i < c.size(); ++i) {
        c[i] = 100'000 + u64{i};
    }
    // A fixed seed on purpose: the same shuffle on every run, so a failure
    // reproduces.
    std::mt19937_64 rng(7); // NOLINT(cert-msc32-c,cert-msc51-cpp)
    std::ranges::shuffle(c, rng);
    for (u64 const x : c) {
        EXPECT_TRUE(w.check_and_set(x)) << x;
    }
    for (u64 const x : c) {
        EXPECT_FALSE(w.may_accept(x)) << x;
        EXPECT_FALSE(w.check_and_set(x)) << x;
    }
}

// A jump far ahead clears the whole ring (wraparound): nothing older than
// the window survives, and nothing in the new window is wrongly marked seen.
TEST(ReplayTest, JumpFarAheadClearsTheRing)
{
    ReplayWindow w;
    for (u64 i = 0; i < 2 * window; ++i) {
        ASSERT_TRUE(w.check_and_set(i));
    }
    u64 const far = 1'000'000'000;
    EXPECT_TRUE(w.check_and_set(far));
    for (u64 i = far - window; i < far; ++i) {
        ASSERT_TRUE(w.may_accept(i)) << i;
    }
    EXPECT_FALSE(w.may_accept(far - window - 1)) << "just outside the window";
}

// The pre-check is read-only: any number of pre-checks of forged counters
// (which then fail decryption, so commit never runs) leave the window as it
// was (§6.1: forged counters cannot advance it).
TEST(ReplayTest, PreCheckNeverChangesTheWindow)
{
    ReplayWindow w;
    ASSERT_TRUE(w.check_and_set(10));
    for (u64 const c : {u64{11}, u64{1'000'000}, reject - 1, u64{9}}) {
        (void)w.may_accept(c);
    }
    EXPECT_TRUE(w.check_and_set(11)) << "11 was never set by its pre-check";
    EXPECT_TRUE(w.check_and_set(9));
    EXPECT_TRUE(w.check_and_set(12)) << "the window did not jump to 1,000,000";
}

// Pre-checks on other threads race with the ordered stage's writes; they may
// be stale, never torn or crashing (TSan checks the races are atomic).
TEST(ReplayTest, ConcurrentPreChecksDuringCommits)
{
    ReplayWindow w;
    std::atomic<bool> stop{false};
    std::atomic<u64> accepted_stale{0};
    std::thread reader([&] {
        u64 c = 0;
        while (!stop.load(std::memory_order_relaxed)) {
            accepted_stale.fetch_add(w.may_accept(c % 50'000) ? 1 : 0, std::memory_order_relaxed);
            ++c;
        }
    });
    for (u64 i = 0; i < 50'000; ++i) {
        ASSERT_TRUE(w.check_and_set(i));
    }
    stop.store(true);
    reader.join();
    for (u64 i = 50'000 - window; i < 50'000; ++i) {
        EXPECT_FALSE(w.check_and_set(i));
    }
}

} // namespace
} // namespace styx::session
