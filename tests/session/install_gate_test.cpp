// Feature 3 §6.4 seams in the handshake engine: the install gate, which
// lets the handshake thread refuse a keypair for a peer that was disabled
// or whose initiation was cancelled (a new epoch) while its handshake was
// in flight, and cancel_pending, which destroys a pending initiation
// (ZeroKeys{pending}).
#include "styx/session/handshake.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/proto/constants.hpp"
#include "styx/session/cookie.hpp"
#include "styx/session/noise.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/random.hpp"
#include "styx/session/rcu.hpp"

#include "test_support.hpp"

#include <gtest/gtest.h>

#include <array>

namespace styx::session {
namespace {

std::array<u8, 32> key_of(u8 tag)
{
    std::array<u8, 32> k{};
    k.fill(tag);
    k[0] = 0x40;
    return k;
}

constexpr std::array<u8, 32> no_psk{};
SourceAddress const src = SourceAddress::v4({198, 51, 100, 7}, 40000);
MonoTime const t0{100 * ns_per_s};

// What the gate was asked, and its answer.
struct Gate {
    bool allow = true;
    int calls = 0;
    PeerId last_peer{};
    bool last_initiator = false;

    static bool allows(void const* ctx, PeerId peer, bool initiator) noexcept
    {
        // The gate's state is the test's; the engine only holds a pointer.
        auto* g = const_cast<Gate*>(static_cast<Gate const*>(ctx)); // NOLINT(*-const-cast)
        ++g->calls;
        g->last_peer = peer;
        g->last_initiator = initiator;
        return g->allow;
    }
    [[nodiscard]] HandshakeConfig config() const
    {
        return HandshakeConfig{.install_gate = InstallGate{.allows = &Gate::allows, .ctx = this}};
    }
};

struct Pair {
    RcuThread rcu;
    Gate ini_gate;
    Gate rsp_gate;
    SystemRandom ini_rng;
    SystemRandom rsp_rng;
    test::TestTables ini_idx;
    test::TestTables rsp_idx;
    HandshakeEngine ini =
        HandshakeEngine::create(StaticIdentity::from_private(key_of(1)), ini_gate.config(), ini_rng,
                                ini_idx.table, *ini_idx.sessions)
            .value();
    HandshakeEngine rsp =
        HandshakeEngine::create(StaticIdentity::from_private(key_of(2)), rsp_gate.config(), rsp_rng,
                                rsp_idx.table, *rsp_idx.sessions)
            .value();
    PeerId to_rsp = ini.add_peer(rsp.public_key(), no_psk).value();
    PeerId to_ini = rsp.add_peer(ini.public_key(), no_psk).value();
    WallTime wall{.unix_seconds = 1'800'000'000, .nanoseconds = 0};

    std::array<u8, proto::initiation_size> initiation(MonoTime now)
    {
        return ini.create_initiation(to_rsp, now, wall).value();
    }
};

TEST(InstallGate, IsAskedOnceForEachCompletedHandshakeWithTheRole)
{
    Pair p;
    auto const r = p.rsp.on_initiation(p.initiation(t0), src, false, t0);
    ASSERT_EQ(r.kind, Outcome::Kind::send_response);
    EXPECT_EQ(p.rsp_gate.calls, 1);
    EXPECT_EQ(p.rsp_gate.last_peer, p.to_ini);
    EXPECT_FALSE(p.rsp_gate.last_initiator);
    ASSERT_EQ(p.ini.on_response(r.response, src, false, t0).kind,
              Outcome::Kind::session_established);
    EXPECT_EQ(p.ini_gate.calls, 1);
    EXPECT_EQ(p.ini_gate.last_peer, p.to_rsp);
    EXPECT_TRUE(p.ini_gate.last_initiator);
}

// A disabled peer's initiation is refused: no response, nothing installed,
// no index taken, and its timestamp is not recorded, so the same message is
// accepted once the peer is enabled again.
TEST(InstallGate, ARefusedInitiationGetsNoResponseAndChangesNothing)
{
    Pair p;
    auto const m = p.initiation(t0);
    p.rsp_gate.allow = false;
    usize const live = p.rsp_idx.table.live();
    auto const refused = p.rsp.on_initiation(m, src, false, t0);
    EXPECT_EQ(refused.kind, Outcome::Kind::drop);
    EXPECT_EQ(refused.reason, DropReason::refused);
    EXPECT_EQ(refused.peer, p.to_ini) << "authenticated: the caller may count it per peer";
    EXPECT_EQ(p.rsp_idx.sessions->keypairs_in_use(), 0U);
    EXPECT_EQ(p.rsp_idx.table.live(), live);
    EXPECT_TRUE(p.rsp.scratch_wiped());

    p.rsp_gate.allow = true;
    EXPECT_EQ(p.rsp.on_initiation(m, src, false, t0 + ns_per_s).kind, Outcome::Kind::send_response);
}

// A response to a cancelled initiation is consumed and its keys destroyed:
// nothing is installed, the index is released, and a second copy finds
// nothing pending.
TEST(InstallGate, ARefusedResponseInstallsNothingAndConsumesThePendingHandshake)
{
    Pair p;
    auto const r = p.rsp.on_initiation(p.initiation(t0), src, false, t0);
    ASSERT_EQ(r.kind, Outcome::Kind::send_response);
    usize const live = p.ini_idx.table.live();
    p.ini_gate.allow = false;
    auto const refused = p.ini.on_response(r.response, src, false, t0);
    EXPECT_EQ(refused.kind, Outcome::Kind::drop);
    EXPECT_EQ(refused.reason, DropReason::refused);
    EXPECT_EQ(refused.peer, p.to_rsp);
    EXPECT_EQ(p.ini_idx.sessions->keypairs_in_use(), 0U);
    EXPECT_EQ(p.ini_idx.sessions->slots(p.to_rsp).current, nullptr);
    EXPECT_EQ(p.ini_idx.table.live(), live - 1) << "the pending handshake's index";
    EXPECT_TRUE(p.ini.scratch_wiped());
    p.ini_gate.allow = true;
    EXPECT_EQ(p.ini.on_response(r.response, src, false, t0).reason, DropReason::unknown_index);
}

TEST(CancelPending, DestroysThePendingInitiationAndReleasesItsIndex)
{
    Pair p;
    usize const before = p.ini_idx.table.live();
    auto const m = p.initiation(t0);
    ASSERT_EQ(p.ini_idx.table.live(), before + 1);
    auto const r = p.rsp.on_initiation(m, src, false, t0);
    ASSERT_EQ(r.kind, Outcome::Kind::send_response);

    EXPECT_TRUE(p.ini.cancel_pending(p.to_rsp));
    EXPECT_EQ(p.ini_idx.table.live(), before);
    EXPECT_EQ(p.ini.on_response(r.response, src, false, t0).reason, DropReason::unknown_index);
    EXPECT_FALSE(p.ini.cancel_pending(p.to_rsp)) << "nothing left to cancel";

    // A new initiation still works.
    auto const r2 = p.rsp.on_initiation(p.initiation(t0 + ns_per_s), src, false, t0 + ns_per_s);
    ASSERT_EQ(r2.kind, Outcome::Kind::send_response);
    EXPECT_EQ(p.ini.on_response(r2.response, src, false, t0 + ns_per_s).kind,
              Outcome::Kind::session_established);
}

} // namespace
} // namespace styx::session
