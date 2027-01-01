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

#include <netinet/in.h>
#include <sys/socket.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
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
    // A worker saw an authenticated packet with no data (a keepalive or a
    // Feature 6 control message) at `t`.
    void receive_empty(MonoTime t)
    {
        PeerActivity& a = peers.activity(peer0);
        touch_activity(a.last_rx, a.wake, tick_of(t), lc::wake_rx, [&]() noexcept {
            pending.push_back(
                WorkerEvent{.kind = WorkerEventKind::activity, .detail = lc::wake_rx, .peer = 0});
            return true;
        });
    }
    // The first half of a worker's data send at `t` (note_sent):
    // tx_first_since_rx, stored before tx_data.
    void send_first_half(MonoTime t) const
    {
        PeerActivity& a = peers.activity(peer0);
        u32 const tick = tick_of(t);
        if (restarts_tx_first(a.tx_first_since_rx.load(), a.last_rx.load(), tick)) {
            a.tx_first_since_rx.store(tick, std::memory_order_relaxed);
        }
    }
    // The second half: tx_data, with the wake bit.
    void send_second_half(MonoTime t)
    {
        PeerActivity& a = peers.activity(peer0);
        touch_activity(a.last_data_tx, a.wake, tick_of(t), lc::wake_tx, [&]() noexcept {
            pending.push_back(
                WorkerEvent{.kind = WorkerEventKind::activity, .detail = lc::wake_tx, .peer = 0});
            return true;
        });
    }
    // A worker sent a data packet at `t` on a keypair created at `key`, the
    // initiator's: past REKEY_AFTER_TIME it asks for a rekey, through the
    // worker's own code. Returns whether an event was raised.
    bool send(MonoTime t, MonoTime key)
    {
        if (t.ns - key.ns <= 120 * ns_per_s) {
            return false;
        }
        bool raised = false;
        want_handshake(peers.activity(peer0).handshake_wanted, [&]() noexcept {
            pending.push_back(WorkerEvent{.kind = WorkerEventKind::handshake_wanted,
                                          .detail = static_cast<u8>(WantReason::rekey_on_send),
                                          .peer = 0});
            raised = true;
            return true;
        });
        return raised;
    }
    // The handshake thread takes the queued requests (nothing reaches the
    // peer). Returns how many initiations it took.
    usize take_requests()
    {
        usize n = 0;
        for (HandshakeRequest const& q : io.requests) {
            n += q.kind == RequestKind::initiate ? 1U : 0U;
        }
        io.requests.clear();
        peers.control(peer0).queued.store(0);
        return n;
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
    MonoTime t{t0.ns + (121 * ns_per_s)};
    r.driver.on_worker_event(WorkerEvent{.kind = WorkerEventKind::handshake_wanted,
                                         .detail = static_cast<u8>(WantReason::rekey_on_send),
                                         .peer = 0},
                             t);
    ASSERT_EQ(r.driver.state(peer0).phase, lc::Phase::rekeying);

    bool flagged = false;
    for (; t.ns < t0.ns + (140 * ns_per_s); t.ns += ms) {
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

// A worker stores a tick, then takes the wake bit and raises its event. A
// sweep that runs between the two sees the new tick while the bit is still
// set: the edge is on its way, not missed (0075; the roam test hit this).
TEST(LifecycleDriver, SweepLeavesAnEdgeOnItsWay)
{
    MonoTime const t0{1'000 * ns_per_s};
    Rig r(t0);
    r.io.key = lc::Keys{.usable = true, .created = t0, .we_initiated = true};
    r.driver.start(1, t0);
    r.driver.on_handshake_result(HandshakeResult{.kind = HandshakeEvent::established,
                                                 .peer = 0,
                                                 .epoch = r.driver.state(peer0).epoch},
                                 t0);
    MonoTime const t1{t0.ns + ns_per_s};
    r.receive(t1);
    r.control(t1);
    ASSERT_NE(r.driver.state(peer0).wake_wanted & lc::wake_tx, 0);

    // A send at t2: the ticks are stored, the bit not yet taken.
    MonoTime const t2{t1.ns + ns_per_s};
    PeerActivity& a = r.peers.activity(peer0);
    a.tx_first_since_rx.store(tick_of(t2), std::memory_order_relaxed);
    a.last_data_tx.store(tick_of(t2), std::memory_order_seq_cst);
    r.driver.sweep(MonoTime{t2.ns + (10 * ms)});
    EXPECT_EQ(r.driver.sweep_corrections(), 0U);

    // The worker takes the bit and its event arrives.
    ASSERT_NE(a.wake.fetch_and(static_cast<u8>(~lc::wake_tx)) & lc::wake_tx, 0);
    r.pending.push_back(
        WorkerEvent{.kind = WorkerEventKind::activity, .detail = lc::wake_tx, .peer = 0});
    MonoTime const t3{t2.ns + (20 * ms)};
    r.control(t3);
    r.driver.sweep(t3);
    EXPECT_EQ(r.driver.sweep_corrections(), 0U);
}

// The worker stores tx_first_since_rx before tx_data. A sweep that reads
// tx_data between the two sees only the first: on its way, not missed.
TEST(LifecycleDriver, SweepLeavesAHalfStoredSendAlone)
{
    MonoTime const t0{1'000 * ns_per_s};
    Rig r(t0);
    r.io.key = lc::Keys{.usable = true, .created = t0, .we_initiated = true};
    r.driver.start(1, t0);
    r.driver.on_handshake_result(HandshakeResult{.kind = HandshakeEvent::established,
                                                 .peer = 0,
                                                 .epoch = r.driver.state(peer0).epoch},
                                 t0);
    // Data in, data out, then a keepalive in: neither the stale rule nor the
    // passive keepalive is armed, and control wants the next send.
    MonoTime const t1{t0.ns + ns_per_s};
    r.receive(t1);
    r.control(t1);
    MonoTime const t2{t1.ns + ns_per_s};
    r.send_first_half(t2);
    r.send_second_half(t2);
    r.control(t2);
    MonoTime const t3{t2.ns + ns_per_s};
    r.receive_empty(t3);
    r.control(t3);
    ASSERT_NE(r.driver.state(peer0).wake_wanted & lc::wake_tx, 0);

    // A sweep between the two halves of the next send.
    MonoTime const t4{t3.ns + ns_per_s};
    r.send_first_half(t4);
    r.driver.sweep(MonoTime{t4.ns + (10 * ms)});
    EXPECT_EQ(r.driver.sweep_corrections(), 0U);

    r.send_second_half(t4);
    MonoTime const t5{t4.ns + (20 * ms)};
    r.control(t5);
    r.driver.sweep(t5);
    EXPECT_EQ(r.driver.sweep_corrections(), 0U);
}

// A worker stored a tick but its event was dropped (ring full: it gave the
// bit back). The first sweep skips the peer; the next, a second later with
// nothing new, corrects it rather than skipping forever (0075).
TEST(LifecycleDriver, SweepCorrectsAnEdgeWhoseEventWasDropped)
{
    MonoTime const t0{1'000 * ns_per_s};
    Rig r(t0);
    r.io.key = lc::Keys{.usable = true, .created = t0, .we_initiated = true};
    r.driver.start(1, t0);
    r.driver.on_handshake_result(HandshakeResult{.kind = HandshakeEvent::established,
                                                 .peer = 0,
                                                 .epoch = r.driver.state(peer0).epoch},
                                 t0);
    MonoTime const t1{t0.ns + ns_per_s};
    r.receive(t1);
    r.control(t1);
    ASSERT_NE(r.driver.state(peer0).wake_wanted & lc::wake_tx, 0);

    MonoTime const t2{t1.ns + ns_per_s};
    r.send_first_half(t2);
    r.peers.activity(peer0).last_data_tx.store(tick_of(t2), std::memory_order_seq_cst);
    r.driver.sweep(MonoTime{t2.ns + (10 * ms)});
    EXPECT_EQ(r.driver.sweep_corrections(), 0U);
    MonoTime const t3{t2.ns + ns_per_s};
#ifdef NDEBUG
    r.driver.sweep(t3);
    EXPECT_EQ(r.driver.sweep_corrections(), 1U);
#else
    EXPECT_DEATH(r.driver.sweep(t3), "sweep_corrections_ == 0");
#endif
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

    MonoTime t{t0.ns + (121 * ns_per_s)};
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

// The regression test for 18039c0: a rekey whose initiations are all lost
// for 40 s, with data sent every millisecond. The workers' sends raise one
// request event for the whole attempt, however many retries it takes. The
// next attempt, 120 s after the new keypair, goes unanswered for its last
// 20 s and raises exactly one more.
TEST(LifecycleDriver, SendsRaiseOneRekeyRequestPerAttemptWhileRetrying)
{
    MonoTime const t0{1'000 * ns_per_s};
    Rig r(t0);
    r.io.key = lc::Keys{.usable = true, .created = t0, .we_initiated = true};
    r.driver.start(1, t0);
    r.driver.on_handshake_result(HandshakeResult{.kind = HandshakeEvent::established,
                                                 .peer = 0,
                                                 .epoch = r.driver.state(peer0).epoch},
                                 t0);
    (void)r.take_requests();

    MonoTime key = t0;
    MonoTime const answered{t0.ns + (160 * ns_per_s)};
    MonoTime const end{answered.ns + (140 * ns_per_s)};
    std::array<usize, 2> events{};
    std::array<usize, 2> initiations{};
    for (MonoTime t{t0.ns + (100 * ns_per_s)}; t.ns < end.ns; t.ns += ms) {
        usize const attempt = t.ns < answered.ns ? 0 : 1;
        events.at(attempt) += r.send(t, key) ? 1U : 0U;
        r.control(t);
        initiations.at(attempt) += r.take_requests();
        if (t.ns == answered.ns) { // the last retry of the first attempt is answered
            key = t;
            r.io.key = lc::Keys{.usable = true, .created = key, .we_initiated = true};
            r.driver.on_handshake_result(HandshakeResult{.kind = HandshakeEvent::established,
                                                         .peer = 0,
                                                         .epoch = r.driver.state(peer0).epoch},
                                         t);
            ASSERT_EQ(r.driver.state(peer0).phase, lc::Phase::established);
        }
    }
    // 40 s of lost initiations: the first and a retry every 5 to 5.333 s.
    EXPECT_GE(initiations[0], 8U) << "the first attempt never retried";
    EXPECT_EQ(events[0], 1U) << "events raised while the first attempt retried";
    EXPECT_GE(initiations[1], 4U) << "the second attempt never retried";
    EXPECT_EQ(events[1], 1U) << "events raised while the second attempt retried";
    EXPECT_EQ(r.driver.state(peer0).phase, lc::Phase::rekeying);
    EXPECT_EQ(r.driver.sweep_corrections(), 0U);
}

} // namespace
} // namespace styx::engine
