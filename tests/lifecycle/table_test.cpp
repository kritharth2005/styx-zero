// Feature 3 §11.1 table tests: one per row of §4.5 (as amended by
// decisions 0030 and 0031), plus each guard's false branch.

#include "peer_harness.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/lifecycle/automaton.hpp"
#include "styx/lifecycle/constants.hpp"
#include "styx/lifecycle/events.hpp"
#include "styx/lifecycle/schedule.hpp"

#include <gtest/gtest.h>

namespace styx::lifecycle {
namespace {

using testing::at_s;
using testing::Peer;
using testing::t0;

constexpr i64 s = ns_per_s;

// --- SetIntent -----------------------------------------------------------------

TEST(LifecycleTable, SameIntentDoesNothing)
{
    Peer p = Peer::enabled(Intent::on_demand);
    u32 const epoch = p.s.epoch;
    p.set_intent(Intent::on_demand);
    EXPECT_EQ(p.last.actions.size(), 0U);
    EXPECT_EQ(p.s.epoch, epoch);
}

TEST(LifecycleTable, DisableFromEveryEnabledPhase)
{
    for (int which = 0; which < 4; ++which) {
        Peer p = Peer::established();
        if (which < 2) {
            p = Peer::enabled(which == 0 ? Intent::on_demand : Intent::always_on);
        }
        if (which == 3) {
            p.want(WantCause::rekey_send); // Rekeying
        }
        u32 const epoch = p.s.epoch;
        p.set_intent(Intent::disabled);
        EXPECT_EQ(p.s.phase, Phase::disabled) << which;
        EXPECT_EQ(p.s.epoch, epoch + 1);
        EXPECT_TRUE(p.has(ActionKind::disable_peer));
        EXPECT_TRUE(p.has(ActionKind::purge_staged));
        EXPECT_TRUE(p.emitted(Event::disabled));
        EXPECT_FALSE(known(p.last.deadline)) << "the timer is cancelled";
        EXPECT_FALSE(p.has(ActionKind::request_initiation));
        EXPECT_FALSE(p.has(ActionKind::send_keepalive));
    }
}

TEST(LifecycleTable, EnableOnDemandGoesIdleAndAsksForEdges)
{
    Peer p;
    p.o.endpoint = true;
    p.set_intent(Intent::on_demand);
    EXPECT_EQ(p.s.phase, Phase::idle);
    EXPECT_EQ(p.s.epoch, 1U);
    EXPECT_TRUE(p.has(ActionKind::enable_peer));
    ASSERT_TRUE(p.has(ActionKind::set_wake));
    EXPECT_EQ(p.first(ActionKind::set_wake).arg, wake_rx | wake_tx);
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
}

TEST(LifecycleTable, EnableAlwaysOnWithEndpointInitiates)
{
    Peer p;
    p.o.endpoint = true;
    p.set_intent(Intent::always_on);
    EXPECT_EQ(p.s.phase, Phase::connecting);
    EXPECT_TRUE(p.initiated(false));
    EXPECT_EQ(p.last.deadline, t0 + (5 * s)) << "retry at 5 s plus (zero) jitter";
}

TEST(LifecycleTable, EnableAlwaysOnWithoutEndpointGoesIdle)
{
    Peer p;
    p.set_intent(Intent::always_on);
    EXPECT_EQ(p.s.phase, Phase::idle);
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
    EXPECT_TRUE(p.has(ActionKind::set_wake));
}

TEST(LifecycleTable, OnDemandToAlwaysOnInitiatesWithoutAKey)
{
    Peer p = Peer::enabled(Intent::on_demand);
    u32 const epoch = p.s.epoch;
    p.set_intent(Intent::always_on);
    EXPECT_EQ(p.s.epoch, epoch + 1);
    EXPECT_EQ(p.s.phase, Phase::connecting);
    EXPECT_TRUE(p.initiated(false));
}

TEST(LifecycleTable, OnDemandToAlwaysOnWithAUsableKeyStaysEstablished)
{
    Peer p = Peer::established(Intent::on_demand);
    p.set_intent(Intent::always_on);
    EXPECT_EQ(p.s.phase, Phase::established);
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
}

TEST(LifecycleTable, AlwaysOnToOnDemandOnlyBumpsTheEpoch)
{
    Peer p = Peer::established(Intent::always_on);
    u32 const epoch = p.s.epoch;
    p.set_intent(Intent::on_demand);
    EXPECT_EQ(p.s.epoch, epoch + 1);
    EXPECT_EQ(p.s.phase, Phase::established);
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
}

// --- results and epochs ------------------------------------------------------------

TEST(LifecycleTable, AResultFromAnEarlierEpochIsDiscarded)
{
    Peer p = Peer::enabled(Intent::always_on);
    for (InputKind const k : {InputKind::initiator_complete, InputKind::responder_complete,
                              InputKind::handshake_failed}) {
        State const before = p.s;
        p.feed(Input{.kind = k, .epoch = p.s.epoch - 1});
        EXPECT_TRUE(p.counted(CounterId::stale_result));
        EXPECT_EQ(p.s.phase, before.phase);
        EXPECT_EQ(p.s.last_derived, before.last_derived);
    }
}

// --- Idle --------------------------------------------------------------------

TEST(LifecycleTable, IdleStagedWithEndpointInitiates)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.want(WantCause::staged);
    EXPECT_EQ(p.s.phase, Phase::connecting);
    EXPECT_TRUE(p.initiated(false));
    EXPECT_EQ(p.s.last_init, t0);
}

TEST(LifecycleTable, IdleStagedWithoutEndpointPurges)
{
    Peer p = Peer::enabled(Intent::on_demand, false);
    p.want(WantCause::staged);
    EXPECT_EQ(p.s.phase, Phase::idle);
    EXPECT_TRUE(p.has(ActionKind::purge_staged));
    EXPECT_TRUE(p.counted(CounterId::no_endpoint));
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
}

TEST(LifecycleTable, IdleRekeyCausesDoNothing)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.want(WantCause::rekey_send);
    EXPECT_EQ(p.s.phase, Phase::idle);
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
}

TEST(LifecycleTable, ResponderCompleteFromIdleGoesConnecting)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.now = at_s(1);
    p.result(InputKind::responder_complete);
    EXPECT_EQ(p.s.phase, Phase::connecting);
    EXPECT_EQ(p.s.last_derived, at_s(1));
    EXPECT_EQ(p.s.last_init, at_s(1)) << "a response counts toward the 5 s limit";
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
}

// Decision 0031 (owner decision 2): a response we sent holds back our own
// initiation for 5 s, as in WireGuard.
TEST(LifecycleTable, AResponseHoldsBackAnInitiationForFiveSeconds)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.result(InputKind::responder_complete);
    p.now = at_s(2);
    p.want(WantCause::staged);
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
    EXPECT_EQ(p.last.deadline, at_s(5)) << "armed at the end of the limit";
    p.to_deadline();
    EXPECT_TRUE(p.initiated(true));
}

// --- Connecting -----------------------------------------------------------------

TEST(LifecycleTable, ConnectingStagedWithinFiveSecondsDoesNotResend)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.want(WantCause::staged);
    p.now = at_s(3);
    p.want(WantCause::staged);
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
    EXPECT_EQ(p.last.deadline, at_s(5));
}

TEST(LifecycleTable, ConnectingStagedAfterFiveSecondsResendsAndResetsTheBudget)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.want(WantCause::staged);
    p.to_deadline(); // a retry: attempts 1
    ASSERT_EQ(p.s.attempts, 1);
    p.now = p.s.last_init + (6 * s);
    p.want(WantCause::staged);
    EXPECT_TRUE(p.initiated(false));
    EXPECT_EQ(p.s.attempts, 0);
}

TEST(LifecycleTable, ConnectingRetryClearsTheSourceAndCounts)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.want(WantCause::staged);
    p.to_deadline();
    EXPECT_TRUE(p.initiated(true));
    EXPECT_TRUE(p.has(ActionKind::clear_source_address));
    EXPECT_EQ(p.s.attempts, 1);
    EXPECT_EQ(p.last.deadline, p.now + (5 * s));
}

// Decision 0031 (owner decision 1): 19 retransmissions, then give up.
TEST(LifecycleTable, OnDemandGivesUpAfterNineteenRetransmissions)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.want(WantCause::staged);
    int retries = 0;
    for (;;) {
        p.to_deadline();
        if (!p.has(ActionKind::request_initiation)) {
            break;
        }
        ++retries;
        ASSERT_LT(retries, 30);
    }
    EXPECT_EQ(retries, 19);
    EXPECT_EQ(p.s.phase, Phase::idle);
    EXPECT_TRUE(p.has(ActionKind::purge_staged));
    EXPECT_TRUE(p.counted(CounterId::attempts_exhausted));
    EXPECT_EQ(p.now, t0 + (i64{20} * 5 * s)) << "20 initiations' worth of 5 s";
}

TEST(LifecycleTable, AlwaysOnBacksOffPastTheBudget)
{
    Peer p = Peer::enabled(Intent::always_on);
    for (int i = 0; i < 19; ++i) {
        p.to_deadline();
        ASSERT_TRUE(p.initiated(true));
    }
    p.to_deadline(); // the budget is spent: the first backoff step, nothing sent
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
    EXPECT_EQ(p.s.phase, Phase::connecting);
    MonoTime prev = p.now;
    for (i64 const gap : {10, 20, 30, 30}) {
        EXPECT_EQ(p.last.deadline, prev + (gap * s));
        p.to_deadline();
        EXPECT_TRUE(p.initiated(true));
        prev = p.now;
    }
}

TEST(LifecycleTable, BackoffJitterIsUpToAQuarterOfTheStep)
{
    EXPECT_EQ(backoff_ns(1, 0), 10 * s);
    EXPECT_LT(backoff_ns(1, 0xffff), (10 * s) + (10 * s / 4));
    EXPECT_GT(backoff_ns(1, 0xffff), (10 * s) + (10 * s / 4) - (1'000'000));
    EXPECT_EQ(backoff_ns(9, 0), 30 * s) << "capped";
    EXPECT_EQ(retry_jitter_ns(0), 0);
    EXPECT_LT(retry_jitter_ns(0xffff), 333 * ns_per_ms);
}

TEST(LifecycleTable, ConnectingInitiatorCompleteIsUp)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.want(WantCause::staged);
    p.now = at_s(1);
    p.install_key(true);
    p.result(InputKind::initiator_complete);
    EXPECT_EQ(p.s.phase, Phase::established);
    EXPECT_TRUE(p.emitted(Event::up));
    EXPECT_TRUE(p.has(ActionKind::ring_doorbells));
    ASSERT_TRUE(p.has(ActionKind::send_keepalive));
    EXPECT_EQ(p.first(ActionKind::send_keepalive).arg, 1) << "to the response's source";
    EXPECT_EQ(p.s.attempts, 0);
    EXPECT_FALSE(p.s.retrying);
}

TEST(LifecycleTable, ConnectingNextPromotedIsUp)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.result(InputKind::responder_complete);
    p.now = at_s(1);
    p.install_key(false);
    p.feed(InputKind::next_promoted);
    EXPECT_EQ(p.s.phase, Phase::established);
    EXPECT_TRUE(p.emitted(Event::up));
    EXPECT_FALSE(p.has(ActionKind::send_keepalive));
}

// --- Established ----------------------------------------------------------------

TEST(LifecycleTable, EstablishedRekeyOnSend)
{
    Peer p = Peer::established();
    p.now = at_s(121);
    p.want(WantCause::rekey_send);
    EXPECT_EQ(p.s.phase, Phase::rekeying);
    EXPECT_TRUE(p.initiated(false));
}

TEST(LifecycleTable, EstablishedRekeyOnReceiveOncePerSession)
{
    Peer p = Peer::established();
    p.now = at_s(166);
    p.want(WantCause::rekey_recv);
    EXPECT_EQ(p.s.phase, Phase::rekeying);
    EXPECT_TRUE(p.s.lastminute_sent);
    // Back to Established without a new session (budget spent), then asked again.
    p.s.phase = Phase::established;
    p.s.retrying = false;
    p.now = at_s(172);
    p.want(WantCause::rekey_recv);
    EXPECT_FALSE(p.has(ActionKind::request_initiation)) << "lastminute_sent";
    EXPECT_EQ(p.s.phase, Phase::established);
}

// Decision 0034 E2 (owner, 2026-12-07): a worker's rekey request in
// Established less than REKEY_TIMEOUT after the last initiation is stale
// (it was raised against the keypair the handshake just replaced) and is
// dropped, as WireGuard drops it, not held back for later. It changes
// nothing: no initiation, no retry armed, no budget spent, the deadline
// (expiry and the keyed rules) as it was.
TEST(LifecycleTable, EstablishedRekeyRequestUnder5sAfterTheLastInitiationIsDropped)
{
    for (WantCause const cause : {WantCause::rekey_send, WantCause::rekey_recv}) {
        Peer p = Peer::established();
        ASSERT_EQ(p.s.last_init, t0);
        p.at(MonoTime{t0.ns + rekey_timeout_ns - 1});
        MonoTime const deadline = p.last.deadline;
        State const before = p.s;
        p.want(cause);
        EXPECT_EQ(p.s.phase, Phase::established);
        EXPECT_EQ(p.last.actions.size(), 0U);
        EXPECT_FALSE(p.s.retrying);
        EXPECT_FALSE(p.s.lastminute_sent) << "the session keeps its last-minute rekey";
        EXPECT_EQ(p.s.attempts, before.attempts);
        EXPECT_EQ(p.last.deadline, deadline);
    }
}

TEST(LifecycleTable, EstablishedRekeyRequestAt5sAfterTheLastInitiationRekeys)
{
    for (WantCause const cause : {WantCause::rekey_send, WantCause::rekey_recv}) {
        Peer p = Peer::established();
        p.now = MonoTime{t0.ns + rekey_timeout_ns};
        p.want(cause);
        EXPECT_EQ(p.s.phase, Phase::rekeying);
        EXPECT_TRUE(p.initiated(false));
        EXPECT_EQ(p.s.lastminute_sent, cause == WantCause::rekey_recv);
    }
}

TEST(LifecycleTable, EstablishedStaleRuleRehandshakes)
{
    Peer p = Peer::established();
    p.o.rx_any = at_s(1);
    p.now = at_s(2);
    p.o.tx_data = at_s(2);
    p.o.tx_first_since_rx = at_s(2);
    p.feed(Input{.kind = InputKind::activity, .wake = wake_tx});
    EXPECT_EQ(p.last.deadline, at_s(2) + (15 * s));
    p.to_deadline();
    EXPECT_EQ(p.s.phase, Phase::rekeying);
    EXPECT_TRUE(p.has(ActionKind::clear_source_address));
    EXPECT_TRUE(p.initiated(false));
}

TEST(LifecycleTable, StaleRuleWaitsForAnEdgeWhenNothingWasSent)
{
    Peer p = Peer::established();
    p.o.rx_any = at_s(1);
    p.at(at_s(2));
    EXPECT_NE(p.s.wake_wanted & wake_tx, 0) << "asks the workers for the next send";
}

TEST(LifecycleTable, StaleRuleNeedsAnEndpoint)
{
    Peer p = Peer::established();
    p.o.endpoint = false;
    p.o.rx_any = at_s(1);
    p.o.tx_first_since_rx = at_s(2);
    p.at(at_s(30));
    EXPECT_EQ(p.s.phase, Phase::established);
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
}

TEST(LifecycleTable, AHandshakeMessageCountsAsAReceiveForTheStaleRule)
{
    Peer p = Peer::established();
    p.o.tx_first_since_rx = at_s(2);
    p.now = at_s(3);
    p.feed(InputKind::handshake_seen);
    p.at(at_s(30));
    EXPECT_EQ(p.s.phase, Phase::established);
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
}

TEST(LifecycleTable, PassiveKeepaliveTenSecondsAfterData)
{
    Peer p = Peer::established();
    p.o.rx_data = at_s(1);
    p.o.rx_any = at_s(1);
    p.now = at_s(1);
    p.feed(Input{.kind = InputKind::activity, .wake = wake_rx});
    EXPECT_EQ(p.last.deadline, at_s(11));
    p.to_deadline();
    ASSERT_TRUE(p.has(ActionKind::send_keepalive));
    EXPECT_EQ(p.first(ActionKind::send_keepalive).arg, 0) << "to the stored endpoint";
    EXPECT_EQ(p.s.phase, Phase::established) << "a fresh key: no rekey";
}

// Found by the randomized traces (P7): steady inbound data must not keep
// pushing the passive keepalive later.
TEST(LifecycleTable, PassiveKeepaliveCountsFromTheFirstUnansweredData)
{
    Peer p = Peer::established();
    p.o.rx_data = at_s(1);
    p.o.rx_any = at_s(1);
    p.now = at_s(1);
    p.feed(Input{.kind = InputKind::activity, .wake = wake_rx});
    for (i64 t = 2; t <= 10; ++t) {
        p.o.rx_data = at_s(t); // more data, no wake asked for it
        p.o.rx_any = at_s(t);
    }
    p.at(at_s(11));
    EXPECT_TRUE(p.has(ActionKind::send_keepalive));
}

TEST(LifecycleTable, ASendDisarmsThePassiveKeepalive)
{
    Peer p = Peer::established();
    p.o.rx_data = at_s(1);
    p.o.rx_any = at_s(1);
    p.now = at_s(1);
    p.feed(Input{.kind = InputKind::activity, .wake = wake_rx});
    EXPECT_NE(p.s.wake_wanted & wake_tx, 0) << "asks to hear about the next send";
    p.now = at_s(3);
    p.o.tx_data = at_s(3);
    p.feed(Input{.kind = InputKind::activity, .wake = wake_tx});
    p.at(at_s(11));
    EXPECT_FALSE(p.has(ActionKind::send_keepalive));
}

TEST(LifecycleTable, PassiveKeepaliveNotAfterAReceivedKeepalive)
{
    Peer p = Peer::established();
    p.o.rx_any = at_s(1); // a keepalive: rx_any only
    p.at(at_s(20));
    EXPECT_FALSE(p.has(ActionKind::send_keepalive));
}

TEST(LifecycleTable, KeepaliveRunsTheSendSideRekeyCheck)
{
    Peer p = Peer::established();
    p.o.rx_data = at_s(115);
    p.o.rx_any = at_s(115);
    p.at(at_s(125)); // 10 s after the data, key 125 s old, we initiated it
    EXPECT_TRUE(p.has(ActionKind::send_keepalive));
    EXPECT_TRUE(p.initiated(false));
    EXPECT_EQ(p.s.phase, Phase::rekeying);
}

TEST(LifecycleTable, KeepaliveDoesNotRekeyAResponderKey)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.result(InputKind::responder_complete);
    p.install_key(false);
    p.feed(InputKind::next_promoted);
    p.o.rx_data = at_s(115);
    p.o.rx_any = at_s(115);
    p.at(at_s(125));
    EXPECT_TRUE(p.has(ActionKind::send_keepalive));
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
}

TEST(LifecycleTable, PersistentKeepaliveCountsOutboundOnly)
{
    Peer p = Peer::established();
    p.s.config.persistent_keepalive_s = 25;
    p.o.rx_any = at_s(20); // inbound traffic does not restart it (A4)
    p.at(at_s(10));
    EXPECT_EQ(p.last.deadline, t0 + (25 * s)) << "25 s after the confirmation keepalive";
    p.to_deadline();
    EXPECT_TRUE(p.has(ActionKind::send_keepalive));
    EXPECT_EQ(p.last.deadline, at_s(50));
}

TEST(LifecycleTable, AlwaysOnProbesASilentPeer)
{
    Peer p = Peer::established(Intent::always_on);
    p.at(at_s(29));
    EXPECT_EQ(p.s.phase, Phase::established);
    p.at(at_s(30));
    EXPECT_EQ(p.s.phase, Phase::rekeying);
    EXPECT_TRUE(p.initiated(false));
}

TEST(LifecycleTable, OnDemandNeverProbes)
{
    Peer p = Peer::established(Intent::on_demand);
    p.at(at_s(60));
    EXPECT_EQ(p.s.phase, Phase::established);
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
}

// Found by the randomized traces: a responder-only always-on peer with no
// endpoint must not find the probe due forever.
TEST(LifecycleTable, ProbeNeedsAnEndpoint)
{
    Peer p = Peer::enabled(Intent::always_on, false);
    p.result(InputKind::responder_complete);
    p.install_key(false);
    p.feed(InputKind::next_promoted);
    ASSERT_EQ(p.s.phase, Phase::established);
    p.at(at_s(60));
    EXPECT_EQ(p.s.phase, Phase::established);
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
}

TEST(LifecycleTable, ProbeAfterZeroDisablesTheProbe)
{
    Peer p = Peer::established(Intent::always_on);
    p.s.config.probe_after_s = 0;
    p.at(at_s(60));
    EXPECT_EQ(p.s.phase, Phase::established);
}

TEST(LifecycleTable, ExpiryWithoutDemandGoesIdleQuietly)
{
    Peer p = Peer::established(Intent::on_demand);
    p.at(at_s(180));
    EXPECT_EQ(p.s.phase, Phase::idle);
    EXPECT_FALSE(p.emitted(Event::down));
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
}

TEST(LifecycleTable, ExpiryWithDemandIsDownAndReconnects)
{
    for (int which = 0; which < 3; ++which) {
        Peer p = Peer::established(which == 0 ? Intent::always_on : Intent::on_demand);
        if (which == 1) {
            p.now = at_s(179);
            p.want(WantCause::staged); // a packet found no usable key
        }
        if (which == 2) {
            p.s.config.persistent_keepalive_s = 200; // decision 0031, owner decision 4
        }
        p.at(at_s(180));
        EXPECT_TRUE(p.emitted(Event::down)) << which;
        EXPECT_EQ(p.s.phase, Phase::connecting) << which;
        EXPECT_TRUE(p.initiated(false)) << which;
    }
}

// --- Rekeying -------------------------------------------------------------------

TEST(LifecycleTable, RekeyingRetriesAndFlagsUnresponsiveAtTwo)
{
    Peer p = Peer::established();
    p.now = at_s(121);
    p.want(WantCause::rekey_send);
    p.to_deadline();
    EXPECT_TRUE(p.initiated(true));
    EXPECT_FALSE(p.emitted(Event::unresponsive));
    p.to_deadline();
    EXPECT_TRUE(p.emitted(Event::unresponsive));
    EXPECT_TRUE(p.s.unresponsive);
    p.to_deadline();
    EXPECT_FALSE(p.emitted(Event::unresponsive)) << "once";
    EXPECT_EQ(p.s.phase, Phase::rekeying) << "traffic is not stopped";
}

TEST(LifecycleTable, RekeyingOnDemandStopsRetryingButKeepsTheKey)
{
    Peer p = Peer::established();
    p.o.key.created = at_s(-50); // so 19 retries fit before expiry
    // Not at 0: a request in the 5 s after the handshake is dropped as
    // stale (decision 0034 E2).
    p.now = at_s(5);
    p.want(WantCause::rekey_send);
    for (int i = 0; i < 19; ++i) {
        p.to_deadline();
        ASSERT_TRUE(p.initiated(true)) << i;
    }
    p.to_deadline();
    EXPECT_EQ(p.s.phase, Phase::established);
    EXPECT_FALSE(p.s.retrying);
    EXPECT_TRUE(p.s.unresponsive) << "still unresponsive";
    EXPECT_FALSE(p.has(ActionKind::purge_staged));
}

TEST(LifecycleTable, RekeyingAlwaysOnBacksOff)
{
    Peer p = Peer::established(Intent::always_on);
    p.o.key.created = at_s(-50);
    p.s.config.probe_after_s = 0;
    // Not at 0: a request in the 5 s after the handshake is dropped as
    // stale (decision 0034 E2).
    p.now = at_s(5);
    p.want(WantCause::rekey_send);
    for (int i = 0; i < 19; ++i) {
        p.to_deadline();
    }
    p.to_deadline();
    EXPECT_EQ(p.s.phase, Phase::rekeying);
    EXPECT_EQ(p.s.backoff_k, 1);
}

TEST(LifecycleTable, RekeyingInitiatorCompleteIsNotUp)
{
    Peer p = Peer::established();
    p.now = at_s(121);
    p.want(WantCause::rekey_send);
    p.install_key(true);
    p.result(InputKind::initiator_complete);
    EXPECT_EQ(p.s.phase, Phase::established);
    EXPECT_FALSE(p.emitted(Event::up));
    EXPECT_TRUE(p.has(ActionKind::send_keepalive));
}

TEST(LifecycleTable, RekeyingResponderCompleteStaysRekeying)
{
    Peer p = Peer::established();
    p.now = at_s(121);
    p.want(WantCause::rekey_send);
    p.now = at_s(122);
    p.result(InputKind::responder_complete);
    EXPECT_EQ(p.s.phase, Phase::rekeying);
    EXPECT_EQ(p.s.last_derived, at_s(122));
    EXPECT_EQ(p.s.last_init, at_s(122));
}

TEST(LifecycleTable, EstablishedResponderCompleteIsAPeerRekey)
{
    Peer p = Peer::established();
    p.now = at_s(100);
    p.result(InputKind::responder_complete);
    EXPECT_EQ(p.s.phase, Phase::established);
    EXPECT_EQ(p.s.last_derived, at_s(100));
}

TEST(LifecycleTable, RekeyingNextPromoted)
{
    Peer p = Peer::established();
    p.now = at_s(121);
    p.want(WantCause::rekey_send);
    p.install_key(false);
    p.feed(InputKind::next_promoted);
    EXPECT_EQ(p.s.phase, Phase::established);
    EXPECT_FALSE(p.emitted(Event::up));
}

TEST(LifecycleTable, RekeyingExpiryIsDownAndKeepsRetrying)
{
    Peer p = Peer::established();
    p.now = at_s(170);
    p.want(WantCause::rekey_send);
    p.at(at_s(180));
    EXPECT_TRUE(p.emitted(Event::down));
    EXPECT_EQ(p.s.phase, Phase::connecting);
    EXPECT_TRUE(p.s.retrying);
}

TEST(LifecycleTable, AReceiveRecoversAnUnresponsivePeer)
{
    for (bool const handshake : {false, true}) {
        Peer p = Peer::established();
        p.now = at_s(121);
        p.want(WantCause::rekey_send);
        p.to_deadline();
        p.to_deadline();
        ASSERT_TRUE(p.s.unresponsive);
        p.now = p.now + s;
        if (handshake) {
            p.feed(InputKind::handshake_seen);
        } else {
            p.o.rx_any = p.now;
            p.feed(Input{.kind = InputKind::activity, .wake = wake_rx});
        }
        EXPECT_TRUE(p.emitted(Event::recovered)) << handshake;
        EXPECT_FALSE(p.s.unresponsive);
    }
}

// --- zeroing ---------------------------------------------------------------------

TEST(LifecycleTable, ZeroingFiveHundredFortySecondsAfterTheLastSession)
{
    Peer p = Peer::established(); // derived and last initiation at t0
    p.at(at_s(539));
    EXPECT_FALSE(p.has(ActionKind::zero_keys));
    EXPECT_EQ(p.s.phase, Phase::idle) << "expired at 180 s";
    p.at(at_s(540));
    EXPECT_TRUE(p.zeroed(zero_arg_slots));
    EXPECT_TRUE(p.zeroed(zero_arg_pending));
    EXPECT_EQ(p.s.phase, Phase::idle);
    EXPECT_FALSE(p.s.slots_residue);
    EXPECT_FALSE(p.s.pending_residue);
    p.at(at_s(2000));
    EXPECT_FALSE(p.has(ActionKind::zero_keys)) << "once";
}

// Decision 0034 (owner decision 4): an always-on peer that keeps retrying
// has its slots zeroed 540 s after the last derivation; its pending
// initiation state is replaced by every retry and never zeroed meanwhile.
TEST(LifecycleTable, AnAlwaysOnPeerThatKeepsRetryingHasItsKeysZeroedAt540Seconds)
{
    Peer p = Peer::established(Intent::always_on); // derived at t0, then the peer goes dark
    MonoTime slots_at = never;
    bool pending = false;
    while (p.now < at_s(2000)) {
        p.to_deadline();
        if (p.zeroed(zero_arg_slots)) {
            ASSERT_FALSE(known(slots_at)) << "once";
            slots_at = p.now;
            EXPECT_EQ(p.s.phase, Phase::connecting) << "the retries go on";
            EXPECT_TRUE(p.s.retrying);
        }
        pending = pending || p.zeroed(zero_arg_pending);
    }
    EXPECT_EQ(slots_at, at_s(540));
    EXPECT_FALSE(pending);
    EXPECT_TRUE(p.s.retrying);
}

// A response we sent derives a keypair that only the peer's first data
// confirms. If that never comes, both clocks run out together.
TEST(LifecycleTable, AnUnconfirmedResponseGoesIdleAfter540Seconds)
{
    Peer p = Peer::enabled(Intent::on_demand, false);
    p.result(InputKind::responder_complete);
    ASSERT_EQ(p.s.phase, Phase::connecting);
    EXPECT_EQ(p.last.deadline, at_s(540));
    p.to_deadline();
    EXPECT_TRUE(p.zeroed(zero_arg_slots));
    EXPECT_FALSE(p.zeroed(zero_arg_pending)) << "no initiation was sent";
    EXPECT_EQ(p.s.phase, Phase::idle) << "nothing left to wait for (P3)";
    EXPECT_TRUE(p.has(ActionKind::purge_staged));
}

// Settle after zeroing (decision 0034): an on-demand peer sent to Idle stays
// there until something wants a key; an always-on one reconnects at once.
// Both have an endpoint here, so the difference is the intent alone (the
// always-on responder learned it after answering, as roaming will in M4).
TEST(LifecycleTable, OnlyAnAlwaysOnPeerReconnectsAfterTheWaitForNothingRule)
{
    for (Intent const x : {Intent::on_demand, Intent::always_on}) {
        Peer p = Peer::enabled(x, false);
        p.result(InputKind::responder_complete);
        ASSERT_EQ(p.s.phase, Phase::connecting);
        ASSERT_FALSE(p.s.retrying);
        p.o.endpoint = true;
        p.to_deadline();
        ASSERT_EQ(p.now, at_s(540));
        ASSERT_TRUE(p.zeroed(zero_arg_slots));
        if (x == Intent::on_demand) {
            EXPECT_EQ(p.s.phase, Phase::idle);
            EXPECT_FALSE(p.has(ActionKind::request_initiation));
            EXPECT_FALSE(known(p.last.deadline)) << "nothing armed: no reconnect later either";
            p.at(at_s(5000));
            EXPECT_FALSE(p.has(ActionKind::request_initiation));
            EXPECT_EQ(p.s.phase, Phase::idle);
        } else {
            EXPECT_EQ(p.s.phase, Phase::connecting);
            EXPECT_TRUE(p.initiated(false));
            EXPECT_TRUE(p.has(ActionKind::purge_staged)) << "Idle first, then Init";
        }
    }
}

// Decision 0031 (owner decision 3): a peer that never completes a handshake
// still has its pending state zeroed 540 s after its last initiation.
TEST(LifecycleTable, APeerThatNeverCompletesIsZeroedAfterItsLastInitiation)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.want(WantCause::staged);
    MonoTime last = p.now;
    while (p.s.phase == Phase::connecting) {
        p.to_deadline();
        if (p.has(ActionKind::request_initiation)) {
            last = p.now;
        }
    }
    ASSERT_EQ(p.s.phase, Phase::idle);
    EXPECT_EQ(p.last.deadline, last + (540 * s));
    p.to_deadline();
    EXPECT_TRUE(p.zeroed(zero_arg_pending));
    EXPECT_FALSE(p.zeroed(zero_arg_slots)) << "nothing was derived";
    EXPECT_FALSE(known(p.last.deadline));
}

TEST(LifecycleTable, AnAlwaysOnPeerThatNeverCompletesIsNotZeroedWhileRetrying)
{
    Peer p = Peer::enabled(Intent::always_on);
    for (int i = 0; i < 100; ++i) {
        p.to_deadline();
        ASSERT_FALSE(p.has(ActionKind::zero_keys)) << i;
    }
    EXPECT_GT(p.now, t0 + (540 * s));
}

// --- fan-out, failures ------------------------------------------------------------

TEST(LifecycleTable, TimeJumpSendsAKeepaliveWithAKey)
{
    Peer p = Peer::established(Intent::on_demand);
    p.now = at_s(50);
    p.feed(InputKind::time_jump);
    EXPECT_TRUE(p.has(ActionKind::send_keepalive));
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
    EXPECT_FALSE(p.has(ActionKind::clear_source_address));
}

TEST(LifecycleTable, PathChangeAlwaysOnSilentPeerAlsoInitiates)
{
    Peer p = Peer::established(Intent::always_on);
    p.now = at_s(16);
    p.feed(InputKind::path_changed);
    EXPECT_TRUE(p.has(ActionKind::clear_source_address));
    EXPECT_TRUE(p.has(ActionKind::send_keepalive));
    EXPECT_TRUE(p.initiated(false));
    EXPECT_EQ(p.s.phase, Phase::rekeying);
}

TEST(LifecycleTable, TimeJumpWithoutAKeyInitiatesOnlyAlwaysOn)
{
    Peer on_demand = Peer::enabled(Intent::on_demand);
    on_demand.feed(InputKind::time_jump);
    EXPECT_FALSE(on_demand.has(ActionKind::request_initiation));
    Peer always_on = Peer::enabled(Intent::always_on);
    always_on.now = at_s(100);
    always_on.s.backoff_k = 3;
    always_on.feed(InputKind::time_jump);
    EXPECT_TRUE(always_on.initiated(false));
    EXPECT_EQ(always_on.s.backoff_k, 0) << "reset";
}

TEST(LifecycleTable, HandshakeFailedNoEndpointGoesIdle)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.want(WantCause::staged);
    p.feed(Input{.kind = InputKind::handshake_failed,
                 .reason = FailReason::no_endpoint,
                 .epoch = p.s.epoch});
    EXPECT_EQ(p.s.phase, Phase::idle);
    EXPECT_TRUE(p.has(ActionKind::purge_staged));
    EXPECT_TRUE(p.counted(CounterId::no_endpoint));
}

TEST(LifecycleTable, HandshakeFailedSlabFullKeepsTheSchedule)
{
    Peer p = Peer::enabled(Intent::on_demand);
    p.want(WantCause::staged);
    p.feed(Input{
        .kind = InputKind::handshake_failed, .reason = FailReason::slab_full, .epoch = p.s.epoch});
    EXPECT_TRUE(p.counted(CounterId::slab_full));
    EXPECT_EQ(p.s.phase, Phase::connecting);
    EXPECT_EQ(p.last.deadline, t0 + (5 * s));
}

// --- decision 0031, owner decision 4 ------------------------------------------------

TEST(LifecycleTable, OnDemandWithPersistentKeepaliveConnectsAtStartup)
{
    Peer const p = Peer::enabled(Intent::on_demand, true, 25);
    EXPECT_EQ(p.s.phase, Phase::connecting);
    EXPECT_TRUE(p.initiated(false));
}

TEST(LifecycleTable, OnDemandWithPersistentKeepaliveButNoEndpointWaits)
{
    Peer const p = Peer::enabled(Intent::on_demand, false, 25);
    EXPECT_EQ(p.s.phase, Phase::idle);
    EXPECT_FALSE(p.has(ActionKind::request_initiation));
}

TEST(LifecycleTable, OnDemandWithPersistentKeepaliveTriesAgainAfterAGiveUp)
{
    Peer p = Peer::enabled(Intent::on_demand, true, 25);
    MonoTime last = p.now;
    while (p.s.phase == Phase::connecting) {
        p.to_deadline();
        if (p.has(ActionKind::request_initiation)) {
            last = p.now;
        }
    }
    ASSERT_EQ(p.s.phase, Phase::idle);
    EXPECT_EQ(p.last.deadline, last + (25 * s)) << "K after the last initiation";
    p.to_deadline();
    EXPECT_TRUE(p.initiated(false));
    EXPECT_EQ(p.s.phase, Phase::connecting);
}

// --- P10 ---------------------------------------------------------------------------

TEST(LifecycleTable, AnEarlyOrRepeatedDeadlineChangesNothing)
{
    Peer p = Peer::established(Intent::always_on);
    MonoTime const due = p.last.deadline;
    State const before = p.s;
    p.at(due + (-1));
    EXPECT_EQ(p.last.actions.size(), 0U);
    EXPECT_EQ(p.last.deadline, due);
    p.at(due + (-1));
    EXPECT_EQ(p.last.actions.size(), 0U);
    EXPECT_EQ(p.s.phase, before.phase);
}

} // namespace
} // namespace styx::lifecycle
