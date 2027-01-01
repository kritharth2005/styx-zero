// Feature 6 §6, §9: the path MTU automaton, scripted cases and simulated
// paths. Real sizes here: TUN MTU 1420, LOW 1280.

#include "sim.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/pmtu/automaton.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <vector>

namespace styx::pmtu {
namespace {

using testing::t0;
constexpr i64 ms = ns_per_ms;
constexpr i64 s = ns_per_s;

// A peer with a scripted path: requests of up to `path` bytes are answered
// after `rtt`, nothing is lost unless `drop` is set.
struct Peer {
    State st{};
    Observed o{.session = true, .tx_data = never};
    MonoTime now = t0;
    MonoTime deadline = never;
    u16 path = 1420;
    i64 rtt = 20 * ms;
    bool drop = false;
    std::vector<Action> sent; // every action so far
    u64 next_token = 1;

    StepResult feed(Input in)
    {
        in.fresh = next_token++;
        StepResult r = step(st, in, now, o);
        deadline = r.deadline;
        for (Action const& a : r.actions) {
            sent.push_back(a);
        }
        return r;
    }
    void start(bool auto_mode = true, u16 high = 1420)
    {
        feed(Input{.kind = InputKind::configure,
                   .auto_mode = auto_mode,
                   .high = high,
                   .low = std::min<u16>(1280, high)});
        feed(Input{.kind = InputKind::connected});
    }
    // Data goes out now; then every request is answered or times out until
    // nothing is outstanding or `until` passes.
    void data() { o.tx_data = now; }
    void settle_by(MonoTime until)
    {
        while (deadline != never && now < until) {
            bool const done = st.phase == Phase::settled || st.phase == Phase::stock ||
                              st.phase == Phase::small || (st.phase == Phase::hello && st.waiting);
            if (done && st.size == 0) {
                return;
            }
            if (st.size != 0 && !drop && st.size <= path && now + rtt < st.timeout_at) {
                now = now + rtt;
                feed(Input{.kind = InputKind::ack, .size = st.size, .token = st.token});
                continue;
            }
            now = deadline;
            feed(Input{.kind = InputKind::deadline});
        }
    }
    [[nodiscard]] usize count(ActionKind k) const
    {
        usize n = 0;
        for (Action const& a : sent) {
            n += a.kind == k ? 1 : 0;
        }
        return n;
    }
};

TEST(PmtuAutomaton, NoHelloBeforeData)
{
    Peer p;
    p.start();
    EXPECT_EQ(p.st.phase, Phase::hello);
    p.now = t0 + 30 * s;
    p.feed(Input{});
    EXPECT_EQ(p.count(ActionKind::send_hello), 0U);
    EXPECT_EQ(p.st.e, 1280); // TCP re-cut to LOW while waiting
    EXPECT_TRUE(p.st.probing);
}

TEST(PmtuAutomaton, CleanPathSettlesInTwoRoundTrips)
{
    Peer p;
    p.start();
    p.data();
    p.feed(Input{});
    ASSERT_EQ(p.count(ActionKind::send_hello), 1U);
    MonoTime const first = p.now;
    p.settle_by(t0 + 10 * s);
    EXPECT_EQ(p.st.phase, Phase::settled);
    EXPECT_EQ(p.st.e, 1420);
    EXPECT_FALSE(p.st.probing);
    EXPECT_EQ(p.now - first, 2 * p.rtt); // §11: hello, then HIGH
    EXPECT_EQ(p.count(ActionKind::send_probe), 1U);
}

TEST(PmtuAutomaton, BisectsToWithinEightBytes)
{
    for (u16 const path : std::array<u16, 4>{1400, 1340, 1300, 1281}) {
        Peer p;
        p.path = path;
        p.start();
        p.data();
        p.feed(Input{});
        p.settle_by(t0 + 300 * s);
        EXPECT_EQ(p.st.phase, Phase::settled) << path;
        EXPECT_LE(p.st.e, path);
        EXPECT_GT(p.st.e + close_enough, path) << path;
    }
}

// 0073 (§9 test 5): a first search publishes its lower bound with probing
// set, so no PTB goes out until Settled.
TEST(PmtuAutomaton, FirstSearchIsProbingUntilSettled)
{
    Peer p;
    p.path = 1340;
    p.start();
    p.data();
    p.feed(Input{});
    p.settle_by(t0 + 60 * s);
    ASSERT_EQ(p.st.phase, Phase::settled);
    usize settled_mtu = 0;
    for (Action const& a : p.sent) {
        if (a.kind == ActionKind::set_mtu && !a.flag) {
            ++settled_mtu;
            EXPECT_EQ(a.size, p.st.e) << "only the settled size is published as settled";
        }
    }
    EXPECT_EQ(settled_mtu, 1U);
}

TEST(PmtuAutomaton, ThreeUnansweredHellosMeanStock)
{
    Peer p;
    p.drop = true;
    p.start();
    p.data();
    p.feed(Input{});
    p.settle_by(t0 + 60 * s);
    EXPECT_EQ(p.st.phase, Phase::stock);
    EXPECT_EQ(p.count(ActionKind::send_hello), 3U);
    EXPECT_EQ(p.st.e, 1420);
    EXPECT_TRUE(p.st.probing); // 0071: nothing confirmed, so no PTB
}

TEST(PmtuAutomaton, PathBelowLowIsSmallThenRetried)
{
    Peer p;
    p.path = 1200;
    p.start();
    p.data();
    p.feed(Input{});
    p.settle_by(t0 + 60 * s);
    EXPECT_EQ(p.st.phase, Phase::small);
    EXPECT_EQ(p.st.e, 1280);
    EXPECT_EQ(p.deadline, p.now + small_retry_ns);
    p.now = p.deadline;
    p.data();
    p.feed(Input{});
    EXPECT_EQ(p.st.phase, Phase::hello);
}

TEST(PmtuAutomaton, VerifyLossRestartsAtHello)
{
    Peer p;
    p.start();
    p.data();
    p.feed(Input{});
    p.settle_by(t0 + 10 * s);
    ASSERT_EQ(p.st.phase, Phase::settled);
    u32 const g = p.st.g;
    p.path = 1400;
    p.now = p.st.check_at + -s;
    p.data();
    p.now = p.deadline;
    p.feed(Input{}); // the verify probe
    p.settle_by(p.now + 40 * s);
    ASSERT_EQ(p.st.phase, Phase::hello);
    EXPECT_EQ(p.st.g, g + 1);
    p.data();
    p.feed(Input{});
    p.settle_by(p.now + 300 * s);
    EXPECT_EQ(p.st.phase, Phase::settled); // found again
    EXPECT_LE(p.st.e, 1400);
}

TEST(PmtuAutomaton, NoVerifyWhenIdle)
{
    Peer p;
    p.start();
    p.data();
    p.feed(Input{});
    p.settle_by(t0 + 10 * s);
    usize const probes = p.count(ActionKind::send_probe);
    for (int i = 0; i < 10; ++i) {
        p.now = p.deadline;
        p.feed(Input{});
    }
    EXPECT_EQ(p.count(ActionKind::send_probe), probes);
}

TEST(PmtuAutomaton, RaiseFindsAGrownPath)
{
    Peer p;
    p.path = 1340;
    p.start();
    p.data();
    p.feed(Input{});
    p.settle_by(t0 + 60 * s);
    ASSERT_EQ(p.st.phase, Phase::settled);
    ASSERT_LT(p.st.e, 1341);
    p.path = 1420;
    usize const before = p.sent.size();
    MonoTime const raise = p.st.raise_at;
    while (p.now < raise) {
        p.data();
        p.settle_by(raise + 5 * s);
        if (p.st.size == 0 && p.deadline != never && p.now < raise) {
            p.now = p.deadline;
            p.feed(Input{});
        }
    }
    p.data();
    p.settle_by(raise + 30 * s);
    EXPECT_EQ(p.st.e, 1420);
    // 0070 rule 5: the raise search kept the settled size, with PTBs.
    for (usize i = before; i < p.sent.size(); ++i) {
        if (p.sent[i].kind == ActionKind::set_mtu) {
            EXPECT_FALSE(p.sent[i].flag) << p.sent[i].size;
        }
    }
}

TEST(PmtuAutomaton, StaleAndDuplicateAcksAreIgnored)
{
    Peer p;
    p.start();
    p.data();
    p.feed(Input{});
    u64 const hello = p.st.token;
    p.now = p.now + p.rtt;
    p.feed(Input{.kind = InputKind::ack, .size = hello_size, .token = hello});
    ASSERT_EQ(p.st.phase, Phase::search);
    State const before = p.st;
    p.feed(Input{.kind = InputKind::ack, .size = hello_size, .token = hello}); // duplicate
    p.feed(Input{.kind = InputKind::ack, .size = 1420, .token = hello});       // stale token
    p.feed(Input{.kind = InputKind::ack, .size = 1300, .token = p.st.token});  // wrong size
    EXPECT_EQ(p.st.lo, before.lo);
    EXPECT_EQ(p.st.phase, Phase::search);
}

TEST(PmtuAutomaton, DisableCancelsEverything)
{
    Peer p;
    p.start();
    p.data();
    p.feed(Input{});
    StepResult const r = p.feed(Input{.kind = InputKind::disable});
    EXPECT_EQ(p.st.phase, Phase::off);
    EXPECT_EQ(r.deadline, never);
    u64 const token = p.st.token;
    p.feed(Input{.kind = InputKind::ack, .size = hello_size, .token = token});
    EXPECT_EQ(p.st.phase, Phase::off);
}

TEST(PmtuAutomaton, OffModeUsesHigh)
{
    Peer p;
    p.start(false);
    p.data();
    p.feed(Input{});
    EXPECT_EQ(p.st.phase, Phase::off);
    EXPECT_EQ(p.st.e, 1420);
    EXPECT_TRUE(p.st.probing);
    EXPECT_EQ(p.count(ActionKind::send_hello), 0U);
}

TEST(PmtuAutomaton, RekeyIsNotARestartButRoamingIs)
{
    Peer p;
    p.start();
    p.data();
    p.feed(Input{});
    p.settle_by(t0 + 10 * s);
    u32 const g = p.st.g;
    p.feed(Input{.kind = InputKind::connected}); // a rekey's session is not a connect
    EXPECT_EQ(p.st.g, g);
    p.feed(Input{.kind = InputKind::restart, .high = 1420, .low = 1280});
    EXPECT_EQ(p.st.g, g + 1);
    EXPECT_EQ(p.st.phase, Phase::hello);
}

TEST(PmtuAutomatonSim, PropertiesHoldOnSimulatedPaths)
{
    for (u64 seed = 1; seed <= 3000; ++seed) {
        testing::Sim sim(seed);
        sim.run(400);
        ASSERT_TRUE(sim.violation().empty()) << "seed " << seed << ": " << sim.violation();
    }
}

} // namespace
} // namespace styx::pmtu
