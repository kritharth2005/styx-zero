// Feature 3 §11.1 WireGuard conformance traces: one scripted trace per
// behaviour confirmed in C2 (decision 0031), run with OnDemand, asserting
// the same actions at the same times as Linux's drivers/net/wireguard
// timers.c and send.c (v7.2) and wireguard-go's timers.go would produce.
// Point (g), the endpoint update, is not the automaton's: it is roaming
// (§7, M4).

#include "peer_harness.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/lifecycle/automaton.hpp"

#include <gtest/gtest.h>

#include <vector>

namespace styx::lifecycle {
namespace {

using testing::at_s;
using testing::Peer;
using testing::t0;

constexpr i64 s = ns_per_s;

// (a) wg_timers_data_sent runs only for non-keepalive sends: a keepalive we
// send never starts the 15 s new-handshake timer.
TEST(WireGuardConformance, AKeepaliveSentDoesNotStartTheStaleRule)
{
    Peer p = Peer::established();
    p.o.rx_data = at_s(1);
    p.o.rx_any = at_s(1);
    p.now = at_s(1);
    p.feed(Input{.kind = InputKind::activity, .wake = wake_rx});
    p.to_deadline();
    ASSERT_TRUE(p.has(ActionKind::send_keepalive));
    ASSERT_EQ(p.now, at_s(11));
    p.at(at_s(40));
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
}

// (a) wg_timers_data_received runs only for a non-empty packet: a received
// keepalive never arms the passive keepalive.
TEST(WireGuardConformance, AKeepaliveReceivedDoesNotTriggerAPassiveKeepalive)
{
    Peer p = Peer::established();
    p.o.rx_any = at_s(1);
    p.at(at_s(1));
    p.at(at_s(30));
    EXPECT_FALSE(p.has(ActionKind::send_keepalive));
}

// (b) A response we send is an authenticated send
// (wg_timers_any_authenticated_packet_sent): it cancels the passive
// keepalive owed for data received before it.
TEST(WireGuardConformance, AResponseSentAnswersReceivedData)
{
    Peer p = Peer::established();
    p.o.rx_data = at_s(1);
    p.o.rx_any = at_s(1);
    p.now = at_s(1);
    p.feed(Input{.kind = InputKind::activity, .wake = wake_rx});
    ASSERT_EQ(p.last.deadline, at_s(11));
    p.now = at_s(3);
    p.result(InputKind::responder_complete); // the peer rekeys; we respond
    p.at(at_s(11));
    EXPECT_FALSE(p.has(ActionKind::send_keepalive));
}

// (b) A handshake message received is an authenticated receive
// (wg_timers_any_authenticated_packet_received): it cancels the stale rule.
TEST(WireGuardConformance, AHandshakeReceivedAnswersSentData)
{
    Peer p = Peer::established();
    p.o.tx_data = at_s(2);
    p.o.tx_first_since_rx = at_s(2);
    p.now = at_s(2);
    p.feed(Input{.kind = InputKind::activity, .wake = wake_tx});
    ASSERT_EQ(p.last.deadline, at_s(17));
    p.now = at_s(3);
    p.feed(InputKind::handshake_seen);
    p.at(at_s(20));
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
}

// The new-handshake timer: 15 s plus jitter after the first data sent with
// nothing received since; later sends do not move it (it is armed only if
// not pending).
TEST(WireGuardConformance, TheStaleRuleCountsFromTheFirstUnansweredSend)
{
    Peer p = Peer::established();
    p.o.rx_any = at_s(1);
    p.o.tx_first_since_rx = at_s(2);
    for (i64 t = 2; t <= 10; ++t) {
        p.o.tx_data = at_s(t);
        p.now = at_s(t);
        p.feed(Input{.kind = InputKind::activity, .wake = wake_tx});
    }
    EXPECT_EQ(p.last.deadline, at_s(17));
    p.to_deadline();
    EXPECT_TRUE(p.has(ActionKind::clear_source_address)) << "wg_socket_clear_peer_endpoint_src";
    EXPECT_TRUE(p.initiated(false));
}

// (c) The 5 s limit (last_sent_handshake) holds back a retransmission too,
// and a response we sent stamps it.
TEST(WireGuardConformance, TheRateLimitHoldsBackARetransmission)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.want(WantCause::staged);
    p.now = at_s(4);
    p.result(InputKind::responder_complete);
    EXPECT_EQ(p.last.deadline, at_s(5));
    p.to_deadline();
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
    EXPECT_EQ(p.last.deadline, at_s(9));
    p.to_deadline();
    EXPECT_TRUE(p.initiated(true));
}

// (d) wg_expired_retransmit_handshake: `attempts > 18` gives up, so a full
// attempt is the first initiation plus 19 retransmissions, 5 s apart (zero
// jitter here), and the give-up comes 5 s after the last.
TEST(WireGuardConformance, TwentyInitiationsThenGiveUp)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.want(WantCause::staged);
    std::vector<i64> sent{0};
    while (p.s.phase == Phase::connecting) {
        p.to_deadline();
        if (p.has(ActionKind::request_initiation)) {
            sent.push_back((p.now - t0) / s);
        }
    }
    std::vector<i64> want;
    for (i64 t = 0; t <= 95; t += 5) {
        want.push_back(t);
    }
    EXPECT_EQ(sent, want);
    EXPECT_EQ(p.now, at_s(100));
    EXPECT_TRUE(p.has(ActionKind::purge_staged)) << "wg_packet_purge_staged_packets";
}

// (d) A non-retry initiation resets the counter even when the rate limit
// holds it back: the retransmit timer then counts from zero again.
TEST(WireGuardConformance, NewDemandResetsTheCounter)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.want(WantCause::staged);
    for (int i = 0; i < 9; ++i) {
        p.to_deadline(); // retransmissions at 5 .. 45
    }
    ASSERT_EQ(p.s.attempts, 9);
    p.now = at_s(47);
    p.want(WantCause::staged); // held back until 50, counter reset
    EXPECT_EQ(p.s.attempts, 0);
    std::vector<i64> sent;
    while (p.s.phase == Phase::connecting) {
        p.to_deadline();
        if (p.has(ActionKind::request_initiation)) {
            sent.push_back((p.now - t0) / s);
        }
    }
    ASSERT_EQ(sent.size(), 19U);
    EXPECT_EQ(sent.front(), 50);
    EXPECT_EQ(sent.back(), 140);
    EXPECT_EQ(p.now, at_s(145));
}

// (e) Jitter is uniform in [0, 333 ms): the largest draw stays below.
TEST(WireGuardConformance, RetransmitJitterStaysBelow333Milliseconds)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.entropy.values.fill(0xffff);
    p.want(WantCause::staged);
    i64 const wait = p.last.deadline - t0;
    EXPECT_GE(wait, 5 * s);
    EXPECT_LT(wait, (5 * s) + (333 * ns_per_ms));
    EXPECT_GT(wait, (5 * s) + (332 * ns_per_ms));
}

// (f) keep_key_fresh after a send: initiator and age > REKEY_AFTER_TIME,
// strictly.
TEST(WireGuardConformance, SendSideRekeyOnlyPast120Seconds)
{
    Peer p = Peer::established();
    p.o.rx_data = at_s(110);
    p.o.rx_any = at_s(110);
    p.at(at_s(110));
    p.to_deadline(); // the passive keepalive at exactly 120 s
    ASSERT_TRUE(p.has(ActionKind::send_keepalive));
    EXPECT_FALSE(p.has(ActionKind::request_initiation)) << "age 120 s is not > 120 s";
    p.o.rx_data = at_s(121);
    p.o.rx_any = at_s(121);
    p.at(at_s(121));
    p.to_deadline();
    ASSERT_TRUE(p.has(ActionKind::send_keepalive));
    EXPECT_TRUE(p.initiated(false));
    EXPECT_EQ(p.s.phase, Phase::rekeying);
}

// (f) A key we did not initiate is never rekeyed on age by this side.
TEST(WireGuardConformance, AResponderKeyIsNotRekeyedOnAge)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.result(InputKind::responder_complete);
    p.install_key(false);
    p.feed(InputKind::next_promoted);
    p.o.rx_data = at_s(140);
    p.o.rx_any = at_s(140);
    p.at(at_s(140));
    p.to_deadline();
    ASSERT_TRUE(p.has(ActionKind::send_keepalive));
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
}

// The receive-side rekey (keep_key_fresh after a receive, 165 s) fires once
// per session; completing a handshake resets it (sent_lastminute_handshake).
TEST(WireGuardConformance, ReceiveSideRekeyOncePerSession)
{
    Peer p = Peer::established();
    p.now = at_s(166);
    p.want(WantCause::rekey_recv);
    ASSERT_TRUE(p.initiated(false));
    ASSERT_TRUE(p.s.lastminute_sent);
    p.now = at_s(167);
    p.install_key(true);
    p.result(InputKind::initiator_complete);
    EXPECT_FALSE(p.s.lastminute_sent);
    p.now = at_s(167 + 166);
    p.want(WantCause::rekey_recv);
    EXPECT_TRUE(p.initiated(false));
}

// (h) A keepalive after consuming a response, to the response's source.
// (WireGuard sends it only if nothing is staged; Styx always does, §9.)
TEST(WireGuardConformance, ConfirmationKeepaliveAfterAResponse)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.want(WantCause::staged);
    p.now = at_s(1);
    p.install_key(true);
    p.result(InputKind::initiator_complete);
    ASSERT_TRUE(p.has(ActionKind::send_keepalive));
    EXPECT_EQ(p.first(ActionKind::send_keepalive).arg, 1);
}

// Zeroing: wg_timers_session_derived restarts the 540 s timer on every
// derivation, a response we send included.
TEST(WireGuardConformance, AResponseSentRestartsTheZeroingClock)
{
    Peer p = Peer::established();
    p.now = at_s(100);
    p.result(InputKind::responder_complete);
    p.at(at_s(540));
    EXPECT_FALSE(p.zeroed(zero_arg_slots));
    p.at(at_s(640));
    EXPECT_TRUE(p.zeroed(zero_arg_slots));
}

// Zeroing after a give-up: WireGuard arms zero_key_material when
// retransmission gives up; Styx zeroes the pending state 540 s after the
// last initiation, which is the same instant to within one retry interval.
TEST(WireGuardConformance, PendingStateIsZeroedAfterAGiveUp)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.want(WantCause::staged);
    while (p.s.phase == Phase::connecting) {
        p.to_deadline();
    }
    ASSERT_EQ(p.now, at_s(100)); // the give-up; the last initiation was at 95 s
    p.to_deadline();
    EXPECT_TRUE(p.zeroed(zero_arg_pending));
    EXPECT_EQ(p.now, at_s(95 + 540));
}

} // namespace
} // namespace styx::lifecycle
