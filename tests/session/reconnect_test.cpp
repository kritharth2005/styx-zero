// §4.3 slab sizing under a mass reconnect: many peers rekey inside one RCU
// grace period (decision 0015, "Retirement headroom"). Keypairs retired in
// that window cannot be reclaimed until it ends, so every install takes a
// fresh slot. The default slab must absorb this without any handshake
// failing with no_keypair.
#include "styx/session/handshake.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/secret.hpp"
#include "styx/crypto/x25519.hpp"
#include "styx/proto/constants.hpp"
#include "styx/proto/messages.hpp"
#include "styx/session/cookie.hpp"
#include "styx/session/noise.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/random.hpp"
#include "styx/session/rcu.hpp"
#include "styx/session/sessions.hpp"
#include "styx/session/tai64n.hpp"

#include "test_support.hpp"

#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <memory>
#include <span>
#include <thread>
#include <utility>
#include <vector>

namespace styx::session {
namespace {

constexpr std::array<u8, 32> no_psk{};
SourceAddress const src = SourceAddress::v4({192, 0, 2, 1}, 51820);
MonoTime const t0{1000 * ns_per_s};
WallTime const wall{.unix_seconds = 1'800'000'000, .nanoseconds = 0};

std::array<u8, 32> private_key(usize i)
{
    // Bytes 1..4 carry the counter: X25519 clamping changes bits of bytes 0
    // and 31, so a counter there would give repeated keys.
    std::array<u8, 32> k{};
    for (usize b = 0; b < 4; ++b) {
        k.at(b + 1) = static_cast<u8>((i + 1) >> (8U * b));
    }
    k[31] = 0x55;
    return k;
}

// The other end of one tunnel, built from the Noise functions directly so
// that a test with hundreds of peers needs no session table (and no locked
// memory) per remote. Takes SystemRandom, not RandomSource: through the base
// class, GCC 16 at -O2 speculatively devirtualizes fill() to IndexRandom's
// and reports a false -Warray-bounds on it.
struct Remote {
    Remote(usize i, crypto::X25519PublicKey const& local)
        : id(StaticIdentity::from_private(private_key(i)))
        , macs(local)
    {
        EXPECT_TRUE(make_peer_keys(keys, id, local, no_psk).has_value());
    }

    // Message 1 to the local engine.
    std::array<u8, proto::initiation_size> initiate(SystemRandom& rng, u32 sender_index)
    {
        crypto::SecretKey32 eph;
        rng.fill(eph.mutable_bytes());
        std::array<u8, proto::initiation_size> m{};
        EXPECT_TRUE(
            create_initiation(m, pending, id, keys, eph, sender_index, ts.next(wall), scratch)
                .has_value());
        macs.add_macs(m, t0);
        return m;
    }

    // Message 2 answering the local engine's message 1.
    std::array<u8, proto::response_size> respond(std::span<u8 const> msg1, SystemRandom& rng,
                                                 u32 sender_index)
    {
        std::array<u8, proto::response_size> out{};
        auto const view = proto::InitiationView::parse(msg1);
        EXPECT_TRUE(view.has_value());
        if (!view) {
            return out;
        }
        ResponderState st;
        EXPECT_TRUE(consume_initiation_static(st, *view, id, scratch).has_value());
        EXPECT_TRUE(consume_initiation_timestamp(st, *view, keys, scratch).has_value());
        rng.fill(scratch.ephemeral.mutable_bytes());
        Session s;
        EXPECT_TRUE(create_response(out, s, st, keys, sender_index, scratch).has_value());
        macs.add_macs(out, t0);
        return out;
    }

    StaticIdentity id;
    PeerKeys keys;
    CookieGenerator macs;
    TimestampSource ts;
    InitiatorState pending;
    Scratch scratch;
};

// Holds one read-side section open on its own thread until released, so no
// RCU grace period can end meanwhile: retired keypairs stay in the slab.
class HeldGracePeriod {
public:
    HeldGracePeriod()
        : reader_([this] {
            RcuThread const rcu;
            RcuReadLock const lock;
            state_.store(1, std::memory_order_release);
            while (state_.load(std::memory_order_acquire) != 2) {
                std::this_thread::yield();
            }
        })
    {
        while (state_.load(std::memory_order_acquire) != 1) {
            std::this_thread::yield();
        }
    }
    ~HeldGracePeriod() { release(); }
    HeldGracePeriod(HeldGracePeriod const&) = delete;
    HeldGracePeriod& operator=(HeldGracePeriod const&) = delete;
    HeldGracePeriod(HeldGracePeriod&&) = delete;
    HeldGracePeriod& operator=(HeldGracePeriod&&) = delete;

    void release()
    {
        if (reader_.joinable()) {
            state_.store(2, std::memory_order_release);
            reader_.join();
        }
    }

private:
    std::atomic<int> state_{0};
    std::thread reader_;
};

// A mass reconnect after an outage: every peer holds all three slots
// (previous, current, and an unconfirmed next from before the outage), then
// every peer completes a handshake inside one grace period, and one peer in
// eight completes two (both sides initiated at once, §10.4). Half the peers
// reconnect as initiator (install to current, retire previous), half as
// responder (install to next, retire the older next). No handshake may fail
// with no_keypair.
//
// 256 peers make the scaled headroom (256 / 8 = 32 slots) larger than the
// old fixed 16; with 4 × peers + 16, the last 16 double handshakes fail.
TEST(ReconnectTest, MassReconnectInsideOneGracePeriodNeverRunsOutOfKeypairs)
{
    constexpr usize peers = 256;
    RcuThread const rcu;
    SystemRandom rng;
    test::TestTables local_tables(peers, 0); // 0: the default slab for `peers`
    SessionTable& sessions = *local_tables.sessions;
    ASSERT_EQ(sessions.keypair_capacity(), SessionTable::keypair_slots_for(peers));
    HandshakeEngine engine =
        HandshakeEngine::create(StaticIdentity::from_private(private_key(peers + 1)),
                                HandshakeConfig{}, rng, local_tables.table, sessions)
            .value();

    std::vector<std::unique_ptr<Remote>> remotes;
    std::vector<PeerId> ids;
    remotes.reserve(peers);
    ids.reserve(peers);
    for (usize i = 0; i < peers; ++i) {
        remotes.push_back(std::make_unique<Remote>(i, engine.public_key()));
        ids.push_back(engine.add_peer(remotes.back()->id.public_key, no_psk).value());
    }

    // Before the outage: previous, current and next all full for every peer.
    // Installed directly (the keys are not used), so setup costs no DH.
    auto fill = [&](PeerId p, bool initiated) {
        Session s;
        s.local_index = test::must(local_tables.table.allocate());
        s.remote_index = 1;
        s.we_initiated = initiated;
        ASSERT_NE(sessions.install(p, std::move(s), t0), nullptr);
    };
    for (PeerId const p : ids) {
        fill(p, true);
        fill(p, true);
        fill(p, false);
    }
    ASSERT_EQ(sessions.keypairs_in_use(), 3 * peers);

    // The reconnect, all inside one grace period.
    HeldGracePeriod held;
    MonoTime const now = t0 + ns_per_s;
    usize installs = 0;
    usize no_keypair = 0;
    auto count = [&](Outcome const& o, Outcome::Kind want) {
        if (o.kind == want) {
            ++installs;
        } else if (o.kind == Outcome::Kind::drop && o.reason == DropReason::no_keypair) {
            ++no_keypair;
        } else {
            ADD_FAILURE() << "kind " << static_cast<int>(o.kind) << " reason "
                          << static_cast<int>(o.reason);
        }
    };
    auto we_initiate = [&](usize i) {
        auto const m1 = engine.create_initiation(ids[i], now, wall);
        ASSERT_TRUE(m1.has_value());
        auto const m2 = remotes[i]->respond(*m1, rng, static_cast<u32>(0x7000'0000 + i));
        count(engine.on_response(m2, src, false, now), Outcome::Kind::session_established);
    };
    auto they_initiate = [&](usize i) {
        auto const m1 = remotes[i]->initiate(rng, static_cast<u32>(0x6000'0000 + i));
        count(engine.on_initiation(m1, src, false, now), Outcome::Kind::send_response);
    };
    for (usize i = 0; i < peers; ++i) {
        if (i % 2 == 0) {
            we_initiate(i);
        } else {
            they_initiate(i);
        }
        if (i % 8 == 0) { // simultaneous initiation: the other direction too
            they_initiate(i);
        }
    }

    EXPECT_EQ(no_keypair, 0U) << "of " << installs + no_keypair << " handshakes";
    EXPECT_EQ(installs, peers + (peers / 8));
    // Nothing was reclaimed: every retired keypair still holds its slot, so
    // the window really was one grace period.
    EXPECT_EQ(sessions.keypairs_in_use(), (3 * peers) + installs);

    held.release();
    sessions.wait_until_reclaimed();
    EXPECT_LE(sessions.keypairs_in_use(), 3 * peers);
}

// Feature 2 §3.3: with an index policy, every local index of a peer's
// handshakes and keypairs satisfies it, whichever side initiates. The
// engine's policy: the low byte, modulo the worker count, is the peer's
// owner worker (peer % W).
struct Workers {
    u32 count = 4;
};

bool owner_accepts(void const* ctx, PeerId peer, u32 index) noexcept
{
    u32 const w = static_cast<Workers const*>(ctx)->count;
    return (index & 0xffU) % w == static_cast<u32>(peer) % w;
}

u32 sender_index(std::span<u8 const> msg)
{
    return u32{msg[4]} | (u32{msg[5]} << 8U) | (u32{msg[6]} << 16U) | (u32{msg[7]} << 24U);
}

TEST(ReconnectTest, IndexPolicyHoldsForInitiatorAndResponder)
{
    constexpr usize peers = 8;
    RcuThread const rcu;
    SystemRandom rng;
    test::TestTables local_tables(peers, 0);
    SessionTable& sessions = *local_tables.sessions;
    Workers const workers{.count = 4};
    HandshakeConfig config;
    config.index_policy = IndexPolicy{.accepts = owner_accepts, .ctx = &workers};
    HandshakeEngine engine =
        HandshakeEngine::create(StaticIdentity::from_private(private_key(peers + 1)), config, rng,
                                local_tables.table, sessions)
            .value();
    std::vector<std::unique_ptr<Remote>> remotes;
    std::vector<PeerId> ids;
    for (usize i = 0; i < peers; ++i) {
        remotes.push_back(std::make_unique<Remote>(i, engine.public_key()));
        ids.push_back(engine.add_peer(remotes.back()->id.public_key, no_psk).value());
    }
    for (int round = 0; round < 4; ++round) {
        MonoTime const now = t0 + ((round + 1) * ns_per_s);
        for (usize i = 0; i < peers; ++i) {
            PeerId const p = ids[i];
            // We initiate: message 1's sender index is ours.
            auto const m1 = engine.create_initiation(p, now, wall);
            ASSERT_TRUE(m1.has_value());
            EXPECT_TRUE(owner_accepts(&workers, p, sender_index(*m1)));
            auto const m2 = remotes[i]->respond(*m1, rng, static_cast<u32>(0x7000'0000 + i));
            auto const est = engine.on_response(m2, src, false, now);
            ASSERT_EQ(est.kind, Outcome::Kind::session_established);
            EXPECT_TRUE(owner_accepts(&workers, p, est.keypair->local_index));

            // They initiate: message 2's sender index is ours.
            auto const r1 = remotes[i]->initiate(rng, static_cast<u32>(0x6000'0000 + i));
            auto const resp = engine.on_initiation(r1, src, false, now + (30 * ns_per_ms));
            ASSERT_EQ(resp.kind, Outcome::Kind::send_response)
                << "drop reason " << static_cast<int>(resp.reason) << ", round " << round
                << ", peer " << i;
            EXPECT_TRUE(owner_accepts(&workers, p, sender_index(resp.response)));
            EXPECT_EQ(resp.keypair->local_index, sender_index(resp.response));
        }
        // Each round retires up to two keypairs per peer through call_rcu.
        // The slab is sized for rekeys minutes apart, not rounds
        // microseconds apart: let the retired ones be reclaimed first (fast
        // builds outran the call_rcu thread and found the slab full).
        sessions.wait_until_reclaimed();
    }
}

} // namespace
} // namespace styx::session
