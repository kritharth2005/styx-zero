// Feature 5 §6.3 (A2): peers added and removed at run time. A removed peer's
// handshake secrets are wiped at once and its keypairs after a grace period;
// its key and prefixes stop matching; its slot can take another peer.
#include "styx/session/handshake.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/x25519.hpp"
#include "styx/proto/messages.hpp"
#include "styx/session/allowed_ips.hpp"
#include "styx/session/cookie.hpp"
#include "styx/session/noise.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/random.hpp"
#include "styx/session/rcu.hpp"
#include "styx/session/sessions.hpp"

#include "test_support.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace styx::session {
namespace {

std::array<u8, 32> key_of(u8 tag)
{
    std::array<u8, 32> k{};
    k.fill(tag);
    k[0] = 0x40;
    return k;
}

std::array<u8, 32> psk_of(u8 tag)
{
    std::array<u8, 32> k{};
    k.fill(tag);
    return k;
}

bool all_zero(std::span<u8 const> b)
{
    return std::ranges::all_of(b, [](u8 x) { return x == 0; });
}

IpPrefix prefix(std::string_view text)
{
    auto const p = IpPrefix::parse(text);
    if (!p) {
        ADD_FAILURE() << "bad prefix " << text;
        return {};
    }
    return *p;
}

SourceAddress const src = SourceAddress::v4({198, 51, 100, 7}, 40000);
MonoTime const t0{100 * ns_per_s};
WallTime const wall{.unix_seconds = 1'800'000'000, .nanoseconds = 0};

struct Pair {
    RcuThread rcu;
    SystemRandom ini_rng;
    SystemRandom rsp_rng;
    test::TestTables ini_idx{8};
    test::TestTables rsp_idx{8};
    HandshakeEngine ini = HandshakeEngine::create(StaticIdentity::from_private(key_of(1)), {},
                                                  ini_rng, ini_idx.table, *ini_idx.sessions)
                              .value();
    HandshakeEngine rsp = HandshakeEngine::create(StaticIdentity::from_private(key_of(2)), {},
                                                  rsp_rng, rsp_idx.table, *rsp_idx.sessions)
                              .value();
    PeerId to_rsp = ini.add_peer(rsp.public_key(), psk_of(7)).value();
    PeerId to_ini = rsp.add_peer(ini.public_key(), psk_of(7)).value();

    Outcome handshake(MonoTime now)
    {
        auto const m = ini.create_initiation(to_rsp, now, wall).value();
        return rsp.on_initiation(m, src, false, now);
    }
};

TEST(RuntimePeers, RemovingWipesTheHandshakeSecretsAndForgetsTheKey)
{
    Pair p;
    ASSERT_EQ(p.handshake(t0).kind, Outcome::Kind::send_response);
    EXPECT_GT(p.rsp_idx.sessions->keypairs_in_use(), 0U);
    // A pending initiation of our own too, so its ephemeral must go as well.
    ASSERT_TRUE(p.rsp.create_initiation(p.to_ini, t0, wall).has_value());
    auto const before = p.rsp.secret_locations(p.to_ini);
    ASSERT_FALSE(all_zero(before.psk));
    ASSERT_FALSE(all_zero(before.static_static));
    ASSERT_FALSE(all_zero(before.pending_ephemeral));

    p.rsp.remove_peer(p.to_ini);
    p.rsp_idx.sessions->retire_all(p.to_ini);
    EXPECT_FALSE(p.rsp.present(p.to_ini));
    auto const after = p.rsp.secret_locations(p.to_ini);
    EXPECT_TRUE(all_zero(after.psk));
    EXPECT_TRUE(all_zero(after.static_static));
    EXPECT_TRUE(all_zero(after.pending_ephemeral));
    EXPECT_TRUE(all_zero(after.stored_cookie));

    p.rsp_idx.sessions->wait_until_reclaimed();
    EXPECT_EQ(p.rsp_idx.sessions->keypairs_in_use(), 0U);
    EXPECT_EQ(p.rsp_idx.table.live(), 0U) << "every index of the peer was released";

    auto const again = p.handshake(t0 + ns_per_s);
    EXPECT_EQ(again.kind, Outcome::Kind::drop);
    EXPECT_EQ(again.reason, DropReason::unknown_peer);
}

TEST(RuntimePeers, AStagedPeerInAnotherSlotCompletesHandshakes)
{
    Pair p;
    p.rsp.remove_peer(p.to_ini);
    PeerId const slot{5};
    p.rsp.stage_peer(slot, p.ini.public_key(), psk_of(7));
    ASSERT_TRUE(p.rsp.add_staged(slot).has_value());
    EXPECT_TRUE(p.rsp.present(slot));
    auto const r = p.handshake(t0);
    ASSERT_EQ(r.kind, Outcome::Kind::send_response);
    EXPECT_EQ(r.peer, slot);
}

TEST(RuntimePeers, AKeyInUseOrOfLowOrderIsRefused)
{
    Pair p;
    PeerId const slot{3};
    p.rsp.stage_peer(slot, p.ini.public_key(), psk_of(1));
    auto const dup = p.rsp.add_staged(slot);
    ASSERT_FALSE(dup.has_value());
    EXPECT_EQ(dup.error(), HandshakeError::key_in_use);
    EXPECT_FALSE(p.rsp.present(slot));

    p.rsp.stage_peer(slot, crypto::X25519PublicKey{}, psk_of(1)); // the all-zero point
    auto const low = p.rsp.add_staged(slot);
    ASSERT_FALSE(low.has_value());
    EXPECT_EQ(low.error(), HandshakeError::all_zero_dh);
    EXPECT_FALSE(p.rsp.present(slot));
    EXPECT_TRUE(all_zero(p.rsp.secret_locations(slot).static_static));
}

TEST(RuntimePeers, KeysThatShareAHashStayFindableAcrossRemovals)
{
    Pair p;
    // Same first 8 bytes: one probe chain in the fixed key index.
    auto collide = [](u8 last) {
        crypto::X25519PublicKey k{};
        k.fill(0x55);
        k[31] = last;
        return k;
    };
    std::vector<PeerId> ids;
    for (u8 i = 1; i <= 5; ++i) {
        ids.push_back(p.rsp.add_peer(collide(i), psk_of(i)).value());
    }
    p.rsp.remove_peer(ids[1]);
    p.rsp.remove_peer(ids[3]);
    for (usize const i : {0U, 2U, 4U}) {
        EXPECT_EQ(p.rsp.add_peer(collide(static_cast<u8>(i + 1)), psk_of(1)).value(), ids[i]);
    }
    EXPECT_EQ(p.handshake(t0).kind, Outcome::Kind::send_response) << "the first peer still found";
    auto const back = p.rsp.add_peer(collide(4), psk_of(4));
    ASSERT_TRUE(back.has_value());
    EXPECT_TRUE(p.rsp.present(*back));
}

TEST(RuntimePeers, PrefixesMoveBetweenPeersAndLeaveWithTheirPeer)
{
    RcuThread const rcu;
    test::TestTables t{4};
    SessionTable& s = *t.sessions;
    std::vector<IpPrefix> const a{prefix("10.0.0.0/8"), prefix("fd00::/64")};
    std::vector<IpPrefix> const b{prefix("10.1.0.0/16")};
    ASSERT_TRUE(s.set_allowed_ips(PeerId{0}, a));
    ASSERT_TRUE(s.set_allowed_ips(PeerId{1}, b));
    std::array<u8, 4> const in_b{10, 1, 2, 3};
    std::array<u8, 4> const in_a{10, 2, 0, 1};
    RcuReadLock const lock;
    EXPECT_EQ(s.route(proto::IpFamily::v4, in_b), PeerId{1});
    EXPECT_EQ(s.route(proto::IpFamily::v4, in_a), PeerId{0});
    // The same prefix set again for another peer moves it, as `wg set` does.
    std::vector<IpPrefix> const moved{prefix("10.0.0.0/8")};
    ASSERT_TRUE(s.set_allowed_ips(PeerId{2}, moved));
    EXPECT_EQ(s.route(proto::IpFamily::v4, in_a), PeerId{2});
    s.remove_allowed_ips(PeerId{1});
    EXPECT_EQ(s.route(proto::IpFamily::v4, in_b), PeerId{2});
    s.remove_allowed_ips(PeerId{2});
    EXPECT_EQ(s.route(proto::IpFamily::v4, in_b), std::nullopt);
    std::array<u8, 16> v6{0xfd};
    EXPECT_EQ(s.route(proto::IpFamily::v6, v6), PeerId{0});
}

} // namespace
} // namespace styx::session
