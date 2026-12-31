// Feature 6 §5, §6: two path drivers back to back over a stand-in path that
// loses requests larger than its MTU. Time is the test's.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/engine/path_driver.hpp"
#include "styx/pmtu/automaton.hpp"
#include "styx/proto/messages.hpp"
#include "styx/rt/timer_wheel.hpp"

#include <gtest/gtest.h>

#include <deque>

namespace styx::engine {
namespace {

namespace pm = styx::pmtu;

constexpr PeerId peer0{0};
constexpr i64 ms = 1'000'000;
constexpr i64 one_way = 5 * ms;

struct Net;

// All public, as a test's stand-in.
struct End final : public PathIo {
    End(Net& net, int side, rt::TimerWheel& wheel)
        : net_(&net)
        , side_(side)
        , driver(1, wheel, *this)
    {
    }
    bool send_ctl(PeerId peer, proto::CtlMessage const& m, bool df) noexcept override;
    void publish_path(PeerId /*peer*/, u16 e_, bool probing_) noexcept override
    {
        e = e_;
        probing = probing_;
    }
    pm::Observed observe_path(PeerId /*peer*/, MonoTime now) noexcept override
    {
        return {.session = true, .tx_data = now >= data_from ? now : pm::never};
    }
    u64 random_token() noexcept override { return ++token_; }

    MonoTime data_from{}; // no data is sent before this
    u16 e = 0;
    bool probing = false;
    int probes = 0;
    int hellos = 0;
    Net* net_;
    int side_;
    u64 token_ = static_cast<u64>(side_) << 32U;
    PathDriver driver;
};

struct Net {
    struct Msg {
        MonoTime at;
        int to;
        proto::CtlMessage m;
    };
    rt::TimerWheel wheel{MonoTime{ns_per_s}};
    u16 path = 1420;    // the largest inner size the path carries
    bool stock = false; // B drops every §5 message, as a stock peer does
    std::deque<Msg> q;
    End a{*this, 0, wheel};
    End b{*this, 1, wheel};

    void run_until(MonoTime end)
    {
        MonoTime t = wheel.now();
        while (t < end) {
            t = MonoTime{t.ns + ms};
            while (!q.empty() && q.front().at <= t) {
                Msg const x = q.front();
                q.pop_front();
                (x.to == 0 ? a : b).driver.on_ctl(peer0, x.m, t);
            }
            wheel.advance(t);
        }
    }
};

bool End::send_ctl(PeerId /*peer*/, proto::CtlMessage const& m, bool df) noexcept
{
    EXPECT_EQ(df, m.kind == proto::CtlKind::probe);
    probes += m.kind == proto::CtlKind::probe ? 1 : 0;
    hellos += m.kind == proto::CtlKind::hello ? 1 : 0;
    u16 const size = m.kind == proto::CtlKind::probe ? m.size : proto::ctl_header_size;
    if (size <= net_->path && (!net_->stock || side_ != 0)) {
        net_->q.push_back(
            {.at = MonoTime{net_->wheel.now().ns + one_way}, .to = 1 - side_, .m = m});
    }
    return true;
}

MonoTime at(i64 ns)
{
    return MonoTime{ns_per_s + ns};
}

TEST(PathDriverTest, SettlesAtThePathMtu)
{
    for (u16 const path : {u16{1420}, u16{1400}, u16{1340}, u16{1290}}) {
        Net n;
        n.path = path;
        n.a.driver.configure(peer0, true, 1420, at(0));
        n.b.driver.configure(peer0, true, 1420, at(0));
        n.a.driver.connected(peer0, at(0));
        n.run_until(at(60 * ns_per_s));
        pm::State const& s = n.a.driver.state(peer0);
        EXPECT_EQ(s.phase, pm::Phase::settled) << path;
        EXPECT_LE(n.a.e, path);
        EXPECT_GT(n.a.e + pm::close_enough, path) << path;
        EXPECT_FALSE(n.a.probing);
        EXPECT_EQ(n.a.hellos, 1);
        EXPECT_GE(n.b.driver.counters(peer0).acks_sent, 2U);
    }
}

TEST(PathDriverTest, PathBelowLowIsSmall)
{
    Net n;
    n.path = 1000;
    n.a.driver.configure(peer0, true, 1420, at(0));
    n.b.driver.configure(peer0, true, 1420, at(0));
    n.a.driver.connected(peer0, at(0));
    n.run_until(at(60 * ns_per_s));
    EXPECT_EQ(n.a.driver.state(peer0).phase, pm::Phase::small);
    EXPECT_EQ(n.a.e, 1280);
    EXPECT_FALSE(n.a.probing) << "Small: drop DF over LOW and return PTB";
}

// §6 verify and raise: the path shrinks (found by the 30 s verify, then a
// new search) and grows back (found at the next raise; 10 s here).
TEST(PathDriverTest, VerifyFindsAShrinkAndRaiseFindsGrowth)
{
    Net n;
    n.a.driver.set_raise_every(10 * ns_per_s);
    n.a.driver.configure(peer0, true, 1420, at(0));
    n.b.driver.configure(peer0, true, 1420, at(0));
    n.a.driver.connected(peer0, at(0));
    n.run_until(at(ns_per_s));
    ASSERT_EQ(n.a.e, 1420);
    n.path = 1340;
    n.run_until(at(60 * ns_per_s));
    EXPECT_FALSE(n.a.probing) << "settled, or a raise search keeping lo";
    EXPECT_LE(n.a.e, 1340);
    EXPECT_GT(n.a.e + pm::close_enough, 1340);
    EXPECT_EQ(n.a.driver.counters(peer0).blackholes, 1U);
    n.path = 1420;
    n.run_until(at(80 * ns_per_s));
    EXPECT_EQ(n.a.e, 1420);
}

TEST(PathDriverTest, CleanPathSettlesInTwoRoundTrips)
{
    Net n;
    n.a.driver.configure(peer0, true, 1420, at(0));
    n.b.driver.configure(peer0, true, 1420, at(0));
    n.a.driver.connected(peer0, at(0));
    n.run_until(at((4 * one_way) + (2 * ms)));
    EXPECT_EQ(n.a.driver.state(peer0).phase, pm::Phase::settled);
    EXPECT_EQ(n.a.e, 1420);
}

// §11: data that starts just after the session is seen within a short
// poll, not the 1 s one (0075).
TEST(PathDriverTest, DataSoonAfterConnectSettlesSoon)
{
    Net n;
    n.a.data_from = at(3 * ms);
    n.a.driver.configure(peer0, true, 1420, at(0));
    n.b.driver.configure(peer0, true, 1420, at(0));
    n.a.driver.connected(peer0, at(0));
    n.run_until(at((20 * ms) + (4 * one_way)));
    EXPECT_EQ(n.a.driver.state(peer0).phase, pm::Phase::settled);
}

TEST(PathDriverTest, StockPeerGetsThreeHellos)
{
    Net n;
    n.stock = true;
    n.a.driver.configure(peer0, true, 1420, at(0));
    n.a.driver.connected(peer0, at(0));
    n.run_until(at(30 * ns_per_s));
    EXPECT_EQ(n.a.driver.state(peer0).phase, pm::Phase::stock);
    EXPECT_EQ(n.a.hellos, 3);
    EXPECT_EQ(n.a.probes, 0);
    EXPECT_EQ(n.a.e, 1420);
}

TEST(PathDriverTest, OffSendsNothing)
{
    Net n;
    n.a.driver.configure(peer0, false, 1340, at(0));
    n.a.driver.connected(peer0, at(0));
    n.run_until(at(10 * ns_per_s));
    EXPECT_EQ(n.a.hellos + n.a.probes, 0);
    EXPECT_EQ(n.a.e, 1340);
    EXPECT_TRUE(n.a.probing);
    EXPECT_EQ(n.wheel.armed(), 0U);
}

TEST(PathDriverTest, DisableCancelsTheTimer)
{
    Net n;
    n.a.driver.configure(peer0, true, 1420, at(0));
    n.a.driver.connected(peer0, at(0));
    n.run_until(at(2 * ms));
    n.a.driver.disable(peer0, at(2 * ms));
    int const sent = n.a.hellos;
    n.run_until(at(20 * ns_per_s));
    EXPECT_EQ(n.a.hellos, sent);
    EXPECT_EQ(n.wheel.armed(), 0U);
}

TEST(PathDriverTest, AcksAreRateLimited)
{
    Net n;
    for (int i = 0; i < 15; ++i) {
        n.b.driver.on_ctl(peer0, {.kind = proto::CtlKind::hello, .size = 16, .token = 7}, at(0));
    }
    EXPECT_EQ(n.b.driver.counters(peer0).acks_sent, 10U);
    EXPECT_EQ(n.b.driver.counters(peer0).acks_limited, 5U);
    n.b.driver.on_ctl(peer0, {.kind = proto::CtlKind::hello, .size = 16, .token = 7},
                      at(PathDriver::ack_interval_ns));
    EXPECT_EQ(n.b.driver.counters(peer0).acks_sent, 11U);
}

} // namespace
} // namespace styx::engine
