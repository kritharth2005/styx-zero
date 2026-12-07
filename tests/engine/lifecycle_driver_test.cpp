// Feature 3 §6: the lifecycle driver on one thread, with a stand-in for the
// rest of the engine (DriverIo) and the workers' side of the wake bits
// (touch_activity, as the worker runs it). Time is the test's.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/engine/lifecycle_driver.hpp"
#include "styx/engine/shared.hpp"
#include "styx/engine/wake.hpp"
#include "styx/lifecycle/automaton.hpp"
#include "styx/lifecycle/events.hpp"
#include "styx/lifecycle/intent.hpp"
#include "styx/rt/timer_wheel.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <span>
#include <string_view>
#include <vector>

namespace styx::engine {
namespace {

namespace lc = styx::lifecycle;

constexpr PeerId peer0{0};
constexpr i64 ms = 1'000'000;

class FakeIo final : public DriverIo {
public:
    std::vector<HandshakeRequest> requests;
    lc::Keys key{};

    void request(HandshakeRequest const& r) noexcept override { requests.push_back(r); }
    bool send_keepalive(PeerId /*peer*/, sockaddr_in6 const& /*to*/,
                        std::string_view /*why*/) noexcept override
    {
        return true;
    }
    void ring_workers() noexcept override {}
    lc::Keys keys(PeerId /*peer*/, MonoTime /*now*/) noexcept override { return key; }
    void fill_random(std::span<u8> out) noexcept override { std::ranges::fill(out, u8{0x5a}); }
};

struct Rig {
    explicit Rig(MonoTime t0)
        : peers(2, 1)
        , wheel(t0)
        , driver(peers, wheel, io)
    {
        peers.clear_activity(t0);
        PeerTable::Immutable& im = peers.configure(peer0);
        im.intent = lc::Intent::on_demand;
        sockaddr_in6 ep{};
        ep.sin6_family = AF_INET6;
        ep.sin6_port = htons(51820);
        peers.endpoint(peer0).store(ep);
    }

    // A worker saw an authenticated data packet at `t`.
    void receive(MonoTime t)
    {
        PeerActivity& a = peers.activity(peer0);
        u32 const tick = tick_of(t);
        for (std::atomic<u32>* f : {&a.last_rx, &a.last_data_rx}) {
            touch_activity(*f, a.wake, tick, lc::wake_rx, [&]() noexcept {
                pending.push_back(WorkerEvent{
                    .kind = WorkerEventKind::activity, .detail = lc::wake_rx, .peer = 0});
                return true;
            });
        }
    }
    // Control's wakeup at `t`: worker events, then due timers.
    void control(MonoTime t)
    {
        for (WorkerEvent const& e : pending) {
            driver.on_worker_event(e, t);
        }
        pending.clear();
        wheel.advance(t);
    }

    PeerTable peers;
    rt::TimerWheel wheel;
    FakeIo io;
    LifecycleDriver driver;
    std::vector<WorkerEvent> pending;
};

// Two evaluations within one tick must read the workers' activity the same
// way: the workers report a change of tick, not of time within a tick. Here
// a peer's rekey goes unanswered while data keeps arriving, so the second
// retry marks it unresponsive with a receive in the same tick; the §6.3
// sweep, run again later in that tick, must find nothing to correct (it
// asserts so in debug builds).
TEST(LifecycleDriver, ActivityWithinOneTickReadsTheSameAtEveryEvaluation)
{
    MonoTime const t0{1'000 * ns_per_s};
    Rig r(t0);
    r.io.key = lc::Keys{.usable = true, .created = t0, .we_initiated = true};
    r.driver.start(1, t0);
    r.driver.on_handshake_result(HandshakeResult{.kind = HandshakeEvent::established,
                                                 .peer = 0,
                                                 .epoch = r.driver.state(peer0).epoch},
                                 t0);
    ASSERT_EQ(r.driver.state(peer0).phase, lc::Phase::established);

    // Past REKEY_AFTER_TIME, a send asks for a rekey; nothing answers it.
    MonoTime t{t0.ns + 121 * ns_per_s};
    r.driver.on_worker_event(WorkerEvent{.kind = WorkerEventKind::handshake_wanted,
                                         .detail = static_cast<u8>(WantReason::rekey_on_send),
                                         .peer = 0},
                             t);
    ASSERT_EQ(r.driver.state(peer0).phase, lc::Phase::rekeying);

    bool flagged = false;
    for (; t.ns < t0.ns + 140 * ns_per_s; t.ns += ms) {
        r.receive(t);
        r.control(t);
        TransitionLog const& log = r.driver.transitions();
        for (usize i = 0; i < log.size(); ++i) {
            flagged = flagged || log.at(i).event == lc::Event::unresponsive;
        }
        // Later in the same tick, with no new tick from any worker.
        MonoTime const later{t.ns + 1};
        if (tick_of(later) == tick_of(t)) {
            r.driver.sweep(later);
        }
    }
    EXPECT_TRUE(flagged) << "the test never reached Unresponsive";
    EXPECT_EQ(r.driver.sweep_corrections(), 0U);
}

// Feature 2's rule, kept: one handshake request event per attempt. While
// the peer is Rekeying the automaton ignores the workers' rekey requests,
// so the request flag stays set and workers raise no more; it is cleared
// when the peer leaves Rekeying. (Cleared at every event, the lost-
// handshake netns runs saw thousands of events a second for the whole
// retry period.)
TEST(LifecycleDriver, OneRekeyRequestEventPerAttempt)
{
    MonoTime const t0{1'000 * ns_per_s};
    Rig r(t0);
    r.io.key = lc::Keys{.usable = true, .created = t0, .we_initiated = true};
    r.driver.start(1, t0);
    r.driver.on_handshake_result(HandshakeResult{.kind = HandshakeEvent::established,
                                                 .peer = 0,
                                                 .epoch = r.driver.state(peer0).epoch},
                                 t0);
    std::atomic<u8>& wanted = r.peers.activity(peer0).handshake_wanted;

    MonoTime t{t0.ns + 121 * ns_per_s};
    wanted.store(1); // as the worker's exchange left it
    r.driver.on_worker_event(WorkerEvent{.kind = WorkerEventKind::handshake_wanted,
                                         .detail = static_cast<u8>(WantReason::rekey_on_send),
                                         .peer = 0},
                             t);
    ASSERT_EQ(r.driver.state(peer0).phase, lc::Phase::rekeying);
    EXPECT_EQ(wanted.load(), 1) << "workers raise nothing more while the attempt runs";
    // The safety net still checks the peer, and finds nothing wrong.
    r.driver.sweep(MonoTime{t.ns + ms});
    EXPECT_EQ(r.driver.sweep_corrections(), 0U);

    // The rekey completes: the next want raises an event again.
    t.ns += 2 * ms;
    r.io.key = lc::Keys{.usable = true, .created = t, .we_initiated = true};
    r.driver.on_handshake_result(HandshakeResult{.kind = HandshakeEvent::established,
                                                 .peer = 0,
                                                 .epoch = r.driver.state(peer0).epoch},
                                 t);
    ASSERT_EQ(r.driver.state(peer0).phase, lc::Phase::established);
    EXPECT_EQ(wanted.load(), 0);
}

} // namespace
} // namespace styx::engine
