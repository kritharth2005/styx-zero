// §4 slots and transitions, §5 sending, §6 receiving, §10.2 and §10.3, at
// the SessionTable level with keys installed directly (no handshake).
#include "styx/session/sessions.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/secret.hpp"
#include "styx/proto/constants.hpp"
#include "styx/proto/messages.hpp"
#include "styx/session/allowed_ips.hpp"
#include "styx/session/index_table.hpp"
#include "styx/session/keypair.hpp"
#include "styx/session/noise.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/rcu.hpp"

#include "test_support.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <initializer_list>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace styx::session {
namespace {

constexpr PeerId peer0{0};
constexpr u32 mtu = 1420;
MonoTime const t0{1000 * ns_per_s};

crypto::SecretKey32 key(u8 tag)
{
    std::array<u8, 32> k{};
    k.fill(tag);
    return crypto::SecretKey32{k};
}

std::vector<IpPrefix> prefixes(std::initializer_list<std::string_view> texts)
{
    std::vector<IpPrefix> out;
    for (auto t : texts) {
        auto p = IpPrefix::parse(t);
        EXPECT_TRUE(p.has_value()) << t;
        if (p) {
            out.push_back(*p);
        }
    }
    return out;
}

// Two sides that share keypairs installed by hand: `a` initiated, `b`
// responded. Each side has its own index table and session table.
struct Side {
    explicit Side(usize peers = 2, usize keypair_slots = 0)
        : idx(SessionTable::indices_needed(peers))
        , table(
              SessionTable::create({.max_peers = peers, .keypair_slots = keypair_slots}, idx.table)
                  .value())
    {
        // Allow everything, unless a test narrows it.
        EXPECT_TRUE(table->set_allowed_ips(peer0, prefixes({"0.0.0.0/0", "::/0"})));
    }
    test::TestIndices idx;
    std::unique_ptr<SessionTable> table;
};

struct Pair {
    Side a;
    Side b;
    u8 next_key = 1;

    // A handshake's worth of keypairs: a initiated (its keypair goes to
    // current), b responded (its keypair goes to next). Either install can
    // fail when the slab is full (§4.3); then nothing is installed on that
    // side and both indices are released.
    std::pair<Keypair*, Keypair*> try_handshake(MonoTime now)
    {
        u8 const k1 = next_key++;
        u8 const k2 = next_key++;
        u32 const ia = test::must(a.idx.table.allocate());
        u32 const ib = test::must(b.idx.table.allocate());
        Session sa{.send_key = key(k1),
                   .recv_key = key(k2),
                   .local_index = ia,
                   .remote_index = ib,
                   .we_initiated = true};
        Session sb{.send_key = key(k2),
                   .recv_key = key(k1),
                   .local_index = ib,
                   .remote_index = ia,
                   .we_initiated = false};
        Keypair* ka = a.table->install(peer0, std::move(sa), now);
        if (ka == nullptr) {
            a.idx.table.release(ia);
        }
        Keypair* kb = b.table->install(peer0, std::move(sb), now);
        if (kb == nullptr) {
            b.idx.table.release(ib);
        }
        return {ka, kb};
    }

    std::pair<Keypair*, Keypair*> handshake(MonoTime now)
    {
        auto const r = try_handshake(now);
        EXPECT_NE(r.first, nullptr);
        EXPECT_NE(r.second, nullptr);
        return r;
    }
};

struct RcuHolder {
    RcuThread rcu; // this test thread reads and retires
};
struct Link : RcuHolder, Pair {};

// A buffer for one outgoing packet with the headroom and tailroom of §5.
struct Tx {
    explicit Tx(std::vector<u8> const& inner)
        : buf(SessionTable::tx_buffer_size(inner.size()), 0)
    {
        std::ranges::copy(inner, buf.begin() + proto::data_header_size);
        pkt.buffer = buf;
        pkt.inner_len = static_cast<u32>(inner.size());
    }
    std::vector<u8> buf;
    TxPacket pkt;
    [[nodiscard]] std::span<u8> wire() { return std::span{buf}.first(pkt.wire_len); }
};

std::vector<u8> ipv4_packet(usize len, std::array<u8, 4> src = {10, 0, 0, 1})
{
    std::vector<u8> p(len, 0x5A);
    p[0] = 0x45;
    p[1] = 0;
    p[2] = static_cast<u8>(len >> 8U);
    p[3] = static_cast<u8>(len);
    std::ranges::copy(src, p.begin() + 12);
    return p;
}

// Sends one packet from `from` and receives it at `to`; returns the commit.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): (from, to) at every call
CommitResult send_one(SessionTable& from, SessionTable& to, std::vector<u8> const& inner,
                      MonoTime now)
{
    RcuReadLock const lock;
    Tx tx(inner);
    auto const sent = from.encrypt(peer0, std::span{&tx.pkt, 1}, mtu, now);
    if (sent.status != SendStatus::ok) {
        ADD_FAILURE() << "send failed";
        return {};
    }
    auto rx = to.decrypt(tx.wire(), now);
    if (!rx) {
        ADD_FAILURE() << "decrypt dropped: " << static_cast<int>(rx.error());
        return {};
    }
    return to.commit(*rx, now);
}

// --- §4.2 slot transitions ---

TEST(SessionsTest, InitiatorInstallsIntoCurrentResponderIntoNext)
{
    Link l;
    auto [ka, kb] = l.handshake(t0);
    auto const sa = l.a.table->slots(peer0);
    auto const sb = l.b.table->slots(peer0);
    EXPECT_EQ(sa.current, ka);
    EXPECT_EQ(sa.next, nullptr);
    EXPECT_EQ(sb.next, kb);
    EXPECT_EQ(sb.current, nullptr);
}

TEST(SessionsTest, ResponderNeverSendsUnderNext)
{
    Link l;
    (void)l.handshake(t0);
    RcuReadLock const lock;
    Tx tx(ipv4_packet(60));
    EXPECT_EQ(l.b.table->encrypt(peer0, std::span{&tx.pkt, 1}, mtu, t0).status,
              SendStatus::no_usable_keypair);
}

TEST(SessionsTest, FirstAuthenticatedPacketUnderNextPromotesIt)
{
    Link l;
    auto [ka, kb] = l.handshake(t0);
    auto const c = send_one(*l.a.table, *l.b.table, {}, t0); // the confirming keepalive
    EXPECT_EQ(c.kind, CommitKind::keepalive);
    EXPECT_TRUE(c.promoted);
    auto const sb = l.b.table->slots(peer0);
    EXPECT_EQ(sb.current, kb);
    EXPECT_EQ(sb.next, nullptr);
    // Now the responder sends.
    EXPECT_EQ(send_one(*l.b.table, *l.a.table, ipv4_packet(60), t0).kind, CommitKind::deliver);
}

TEST(SessionsTest, RekeyAtTheInitiatorShiftsCurrentToPrevious)
{
    Link l;
    auto [k1a, k1b] = l.handshake(t0);
    (void)send_one(*l.a.table, *l.b.table, {}, t0);
    auto [k2a, k2b] = l.handshake(t0 + (121 * ns_per_s));
    auto const sa = l.a.table->slots(peer0);
    EXPECT_EQ(sa.previous, k1a);
    EXPECT_EQ(sa.current, k2a);
    // b: the old keypair is still current, the new one waits in next; the
    // old one keeps receiving until the new one is confirmed (invariant 4).
    auto const sb = l.b.table->slots(peer0);
    EXPECT_EQ(sb.current, k1b);
    EXPECT_EQ(sb.next, k2b);
    // A packet that a sent under k1 before the rekey still arrives at b.
    // (Sent now under k2: b promotes k2, k1 becomes previous.)
    auto const c = send_one(*l.a.table, *l.b.table, ipv4_packet(60), t0 + (121 * ns_per_s));
    EXPECT_EQ(c.kind, CommitKind::deliver);
    EXPECT_TRUE(c.promoted);
    auto const sb2 = l.b.table->slots(peer0);
    EXPECT_EQ(sb2.previous, k1b);
    EXPECT_EQ(sb2.current, k2b);
}

// Invariant 4 and §10.2 "a replayed initiation never replaces current": at
// the responder, a new handshake only ever lands in next; current keeps
// working until the new keypair is confirmed by an authenticated packet.
TEST(SessionsTest, UnconfirmedHandshakeNeverReplacesCurrent)
{
    Link l;
    auto [k1a, k1b] = l.handshake(t0);
    (void)send_one(*l.a.table, *l.b.table, {}, t0); // confirm k1 at b
    for (int i = 0; i < 3; ++i) {
        // Responder-side installs only (as for replayed or unanswered
        // initiations): current stays k1, next is replaced each time.
        u32 const ib = test::must(l.b.idx.table.allocate());
        Session s{.send_key = key(200),
                  .recv_key = key(201),
                  .local_index = ib,
                  .remote_index = 1,
                  .we_initiated = false};
        auto* kn = l.b.table->install(peer0, std::move(s), t0);
        auto const sb = l.b.table->slots(peer0);
        EXPECT_EQ(sb.current, k1b);
        EXPECT_EQ(sb.next, kn);
    }
    EXPECT_EQ(send_one(*l.b.table, *l.a.table, ipv4_packet(60), t0).kind, CommitKind::deliver);
}

TEST(SessionsTest, KeypairOlderThanRejectAfterTimeIsUnusable)
{
    Link l;
    (void)l.handshake(t0);
    MonoTime const old = t0 + (180 * ns_per_s);
    RcuReadLock const lock;
    Tx tx(ipv4_packet(60));
    EXPECT_EQ(l.a.table->encrypt(peer0, std::span{&tx.pkt, 1}, mtu, old).status,
              SendStatus::no_usable_keypair);
    // A packet encrypted before the limit is not accepted after it.
    Tx tx2(ipv4_packet(60));
    ASSERT_EQ(l.a.table->encrypt(peer0, std::span{&tx2.pkt, 1}, mtu, old + (-1)).status,
              SendStatus::ok);
    EXPECT_EQ(l.b.table->decrypt(tx2.wire(), old).error(), RxDrop::expired);
}

TEST(SessionsTest, RetireAllWipesEverySlot)
{
    Link l;
    (void)l.handshake(t0);
    (void)send_one(*l.a.table, *l.b.table, {}, t0);
    (void)l.handshake(t0 + ns_per_s);
    l.a.table->retire_all(peer0);
    auto const sa = l.a.table->slots(peer0);
    EXPECT_EQ(sa.previous, nullptr);
    EXPECT_EQ(sa.current, nullptr);
    EXPECT_EQ(sa.next, nullptr);
    l.a.table->wait_until_reclaimed();
    EXPECT_EQ(l.a.table->keypairs_in_use(), 0U);
    EXPECT_EQ(l.a.idx.table.live(), 0U) << "retired keypairs release their indices";
}

// Decision 0015 "Retirement headroom": 4 slots per peer plus max(16, peers / 8).
TEST(SessionsTest, DefaultSlabHeadroomScalesWithPeers)
{
    static_assert(SessionTable::keypair_slots_for(1) == 4 + 16);
    static_assert(SessionTable::keypair_slots_for(128) == 512 + 16);
    static_assert(SessionTable::keypair_slots_for(136) == 544 + 17);
    static_assert(SessionTable::keypair_slots_for(10'000) == 40'000 + 1'250);
    SUCCEED();
}

TEST(SessionsTest, FullSlabFailsTheInstallCleanly)
{
    RcuThread const rcu;
    Side s(1, 2);
    auto session = [&](bool initiated) {
        return Session{.send_key = key(1),
                       .recv_key = key(2),
                       .local_index = test::must(s.idx.table.allocate()),
                       .remote_index = 9,
                       .we_initiated = initiated};
    };
    Keypair* const next = s.table->install(peer0, session(false), t0);
    Keypair* const current = s.table->install(peer0, session(true), t0);
    ASSERT_NE(next, nullptr);
    ASSERT_NE(current, nullptr);
    EXPECT_EQ(s.table->keypairs_in_use(), 2U);
    // A third keypair has no slot: the install fails and the slots are as
    // they were. The index stays the caller's (the engine releases it).
    auto third = session(false);
    u32 const idx = third.local_index;
    EXPECT_EQ(s.table->install(peer0, std::move(third), t0), nullptr);
    auto const sl = s.table->slots(peer0);
    EXPECT_EQ(sl.next, next);
    EXPECT_EQ(sl.current, current);
    EXPECT_EQ(s.idx.table.live(), 3U);
    s.idx.table.release(idx);
}

// --- §5 sending and §6 receiving ---

// §10.2 padding: every inner length from 0 to MTU round-trips, and the
// padding is stripped.
TEST(SessionsTest, EveryInnerLengthRoundTripsWithPaddingStripped)
{
    Link l;
    (void)l.handshake(t0);
    for (usize len = 0; len <= mtu; ++len) {
        std::vector<u8> inner;
        if (len >= 20) {
            inner = ipv4_packet(len);
        } else if (len > 0) {
            continue; // not an IP packet; checked separately below
        }
        RcuReadLock const lock;
        Tx tx(inner);
        ASSERT_EQ(l.a.table->encrypt(peer0, std::span{&tx.pkt, 1}, mtu, t0).status, SendStatus::ok);
        usize const padded = std::max(len, std::min((len + 15) & ~usize{15}, usize{mtu}));
        EXPECT_EQ(tx.pkt.wire_len, 32 + padded) << len;
        auto rx = l.b.table->decrypt(tx.wire(), t0);
        ASSERT_TRUE(rx.has_value()) << len;
        auto const c = l.b.table->commit(*rx, t0);
        if (len == 0) {
            EXPECT_EQ(c.kind, CommitKind::keepalive);
        } else {
            ASSERT_EQ(c.kind, CommitKind::deliver) << len;
            EXPECT_TRUE(std::ranges::equal(c.packet, inner)) << len;
        }
    }
}

TEST(SessionsTest, NonIpPlaintextIsDropped)
{
    Link l;
    (void)l.handshake(t0);
    auto const c = send_one(*l.a.table, *l.b.table, std::vector<u8>(19, 0x45), t0);
    EXPECT_EQ(c.kind, CommitKind::drop);
    EXPECT_EQ(c.reason, RxDrop::bad_inner_packet);
    EXPECT_TRUE(c.authenticated) << "it authenticated; only the inner packet is bad";
}

// Feature 6 §5: a 0xF1 plaintext goes to the engine whole, padding included,
// with no allowed-IPs check (it has no source address).
TEST(SessionsTest, ControlPlaintextIsReturnedWhole)
{
    Link l;
    ASSERT_TRUE(l.b.table->set_allowed_ips(peer0, prefixes({"10.0.0.0/24"})));
    (void)l.handshake(t0);
    std::vector<u8> msg(16, 0);
    msg[0] = 0xF1;
    // Inline send_one: c.packet points into the receive buffer.
    RcuReadLock const lock;
    Tx tx(msg);
    ASSERT_EQ(l.a.table->encrypt(peer0, std::span{&tx.pkt, 1}, mtu, t0).status, SendStatus::ok);
    auto rx = l.b.table->decrypt(tx.wire(), t0);
    ASSERT_TRUE(rx.has_value());
    auto const c = l.b.table->commit(*rx, t0);
    EXPECT_EQ(c.kind, CommitKind::control);
    EXPECT_TRUE(c.authenticated);
    EXPECT_TRUE(std::ranges::equal(c.packet, msg));
}

// §10.2 / §10.3: cryptokey routing checks the inner source on receive.
TEST(SessionsTest, InnerSourceOutsideAllowedIpsIsDropped)
{
    Link l;
    ASSERT_TRUE(l.b.table->set_allowed_ips(peer0, prefixes({"10.0.0.0/24"})));
    (void)l.handshake(t0);
    EXPECT_EQ(send_one(*l.a.table, *l.b.table, ipv4_packet(40, {10, 0, 0, 77}), t0).kind,
              CommitKind::deliver);
    auto const c = send_one(*l.a.table, *l.b.table, ipv4_packet(40, {10, 0, 1, 1}), t0);
    EXPECT_EQ(c.kind, CommitKind::drop);
    EXPECT_EQ(c.reason, RxDrop::not_allowed);
    // The destination is not what is checked: a packet *to* 10.0.0.5 from
    // outside is still dropped.
    auto p = ipv4_packet(40, {192, 168, 1, 1});
    p[16] = 10, p[17] = 0, p[18] = 0, p[19] = 5;
    EXPECT_EQ(send_one(*l.a.table, *l.b.table, p, t0).reason, RxDrop::not_allowed);
}

TEST(SessionsTest, ReplayedDataPacketIsDroppedBeforeDecryption)
{
    Link l;
    (void)l.handshake(t0);
    RcuReadLock const lock;
    Tx tx(ipv4_packet(60));
    ASSERT_EQ(l.a.table->encrypt(peer0, std::span{&tx.pkt, 1}, mtu, t0).status, SendStatus::ok);
    std::vector<u8> copy(tx.wire().begin(), tx.wire().end());
    auto rx = l.b.table->decrypt(tx.wire(), t0);
    ASSERT_TRUE(rx.has_value());
    EXPECT_EQ(l.b.table->commit(*rx, t0).kind, CommitKind::deliver);
    EXPECT_EQ(l.b.table->decrypt(copy, t0).error(), RxDrop::replay) << "step 5";
}

// Two copies of a packet can both pass step 5 on different threads before
// either commits; only one may pass step 7 (§6.1).
TEST(SessionsTest, DuplicatesThatBothDecryptCommitOnce)
{
    Link l;
    (void)l.handshake(t0);
    RcuReadLock const lock;
    Tx tx(ipv4_packet(60));
    ASSERT_EQ(l.a.table->encrypt(peer0, std::span{&tx.pkt, 1}, mtu, t0).status, SendStatus::ok);
    std::vector<u8> copy(tx.wire().begin(), tx.wire().end());
    auto r1 = l.b.table->decrypt(tx.wire(), t0);
    auto r2 = l.b.table->decrypt(copy, t0);
    ASSERT_TRUE(r1.has_value());
    ASSERT_TRUE(r2.has_value());
    EXPECT_EQ(l.b.table->commit(*r1, t0).kind, CommitKind::deliver);
    auto const c2 = l.b.table->commit(*r2, t0);
    EXPECT_EQ(c2.kind, CommitKind::drop);
    EXPECT_EQ(c2.reason, RxDrop::replay);
}

// §6.1: a forged packet changes nothing: its counter does not move the
// window (invariant 3) and its bytes are left as they were.
TEST(SessionsTest, ForgedPacketLeavesWindowAndBufferUnchanged)
{
    Link l;
    (void)l.handshake(t0);
    RcuReadLock const lock;
    Tx tx(ipv4_packet(60));
    ASSERT_EQ(l.a.table->encrypt(peer0, std::span{&tx.pkt, 1}, mtu, t0).status, SendStatus::ok);
    auto forged = std::vector<u8>(tx.wire().begin(), tx.wire().end());
    // Counter 5,000,000 and a flipped ciphertext byte.
    forged[8 + 3] = 0x4C;
    forged[20] ^= 1U;
    auto const before = forged;
    EXPECT_EQ(l.b.table->decrypt(forged, t0).error(), RxDrop::auth_failed);
    EXPECT_EQ(forged, before);
    // The genuine counter-0 packet is still accepted, and so is counter 1.
    auto rx = l.b.table->decrypt(tx.wire(), t0);
    ASSERT_TRUE(rx.has_value());
    EXPECT_EQ(l.b.table->commit(*rx, t0).kind, CommitKind::deliver);
    EXPECT_EQ(send_one(*l.a.table, *l.b.table, ipv4_packet(60), t0).kind, CommitKind::deliver);
}

// Feature 5 §2, §5.3: prepare on one thread, open on helper threads, commit in
// order on the first.
struct StagedResult {
    CommitKind kind = CommitKind::drop;
    RxDrop reason = RxDrop::malformed;
    std::vector<u8> packet;
};

// Arrival order for `wires`: swaps, duplicates, and a forged copy of wire 5.
std::vector<std::vector<u8>> arrivals_of(std::vector<std::vector<u8>> const& wires)
{
    std::vector<std::vector<u8>> out;
    for (usize i = 0; i < wires.size(); ++i) {
        usize j = i;
        if (i % 7 == 3 && i + 1 < wires.size()) {
            j = i + 1;
        } else if (i % 7 == 4) {
            j = i - 1;
        }
        out.push_back(wires[j]);
        if (i % 11 == 0) {
            out.push_back(wires[i]);
        }
    }
    out.push_back(wires[5]);
    out.back()[30] ^= 1U;
    return out;
}

// Opens the prepared packets of `rx` on four threads; ok[i] says which authenticated.
std::vector<u8> open_on_helpers(std::vector<std::optional<RxPacket>> const& rx)
{
    std::vector<u8> ok(rx.size(), 0);
    std::vector<std::thread> helpers;
    constexpr usize threads = 4;
    helpers.reserve(threads);
    for (usize h = 0; h < threads; ++h) {
        helpers.emplace_back([&, h] {
            RcuThread const rcu;
            RcuReadLock const lock;
            for (usize i = h; i < rx.size(); i += threads) {
                ok[i] = rx[i] && SessionTable::open(*rx[i]) ? 1 : 0;
            }
        });
    }
    for (auto& t : helpers) {
        t.join();
    }
    return ok;
}

std::vector<StagedResult> staged_receive(SessionTable& table, std::vector<std::vector<u8>>& in)
{
    RcuReadLock const lock;
    std::vector<StagedResult> out(in.size());
    std::vector<std::optional<RxPacket>> rx(in.size());
    for (usize i = 0; i < in.size(); ++i) {
        auto const p = table.prepare(in[i], t0);
        if (p) {
            rx[i] = *p;
        } else {
            out[i].reason = p.error();
        }
    }
    auto const ok = open_on_helpers(rx);
    for (usize i = 0; i < in.size(); ++i) {
        auto const& p = rx[i];
        if (!p.has_value()) {
            continue;
        }
        if (ok[i] == 0) {
            out[i].reason = RxDrop::auth_failed;
            continue;
        }
        auto const c = table.commit(*p, t0);
        out[i] = {.kind = c.kind, .reason = c.reason, .packet = {c.packet.begin(), c.packet.end()}};
    }
    return out;
}

// The same results as decrypt and commit, packet by packet.
TEST(SessionsTest, StagedReceiveMatchesDecryptAndCommit)
{
    // Two links with the same indices and keys: one staged, one the reference.
    Link l;
    Pair m;
    for (Pair* k : {static_cast<Pair*>(&l), &m}) {
        k->a.idx.push(0x01020304);
        k->b.idx.push(0x0A0B0C0D);
        (void)k->handshake(t0);
    }
    std::vector<std::vector<u8>> wires;
    {
        RcuReadLock const lock;
        for (usize i = 0; i < 96; ++i) {
            Tx tx(ipv4_packet(40 + (i * 13 % 1300)));
            ASSERT_EQ(l.a.table->encrypt(peer0, std::span{&tx.pkt, 1}, mtu, t0).status,
                      SendStatus::ok);
            wires.emplace_back(tx.wire().begin(), tx.wire().end());
        }
    }
    auto arrivals = arrivals_of(wires);
    auto copies = arrivals;
    auto const staged = staged_receive(*l.b.table, arrivals);
    RcuReadLock const lock;
    for (usize i = 0; i < copies.size(); ++i) {
        auto const d = m.b.table->decrypt(copies[i], t0);
        // Accept and reject match (§5.3). A packet refused here as a known
        // replay was prepared before its twin's commit when staged, so it is
        // refused later, as a replay or, if forged, as a tag failure.
        if (!d) {
            EXPECT_EQ(staged[i].kind, CommitKind::drop) << i;
            EXPECT_TRUE(d.error() == RxDrop::replay || staged[i].reason == d.error()) << i;
            continue;
        }
        auto const c = m.b.table->commit(*d, t0);
        EXPECT_EQ(staged[i].kind, c.kind) << i;
        EXPECT_EQ(staged[i].reason, c.reason) << i;
        EXPECT_TRUE(std::ranges::equal(staged[i].packet, c.packet)) << i;
    }
}

TEST(SessionsTest, UnknownReceiverIndexIsDropped)
{
    Link l;
    (void)l.handshake(t0);
    RcuReadLock const lock;
    std::vector<u8> d(32, 0);
    d[0] = 4;
    d[4] = 0x77;
    EXPECT_EQ(l.b.table->decrypt(d, t0).error(), RxDrop::unknown_index);
    d[0] = 5;
    EXPECT_EQ(l.b.table->decrypt(d, t0).error(), RxDrop::malformed);
}

// §10.2 roaming rule: only a counter above every counter seen so far makes
// the source an endpoint candidate.
TEST(SessionsTest, OnlyANewHighestCounterIsAnEndpointCandidate)
{
    Link l;
    (void)l.handshake(t0);
    RcuReadLock const lock;
    std::vector<std::unique_ptr<Tx>> pkts;
    for (int i = 0; i < 3; ++i) {
        pkts.push_back(std::make_unique<Tx>(ipv4_packet(40)));
        ASSERT_EQ(l.a.table->encrypt(peer0, std::span{&pkts.back()->pkt, 1}, mtu, t0).status,
                  SendStatus::ok);
    }
    auto commit_of = [&](int i) {
        auto rx = l.b.table->decrypt(pkts[static_cast<usize>(i)]->wire(), t0);
        EXPECT_TRUE(rx.has_value());
        return l.b.table->commit(*rx, t0);
    };
    EXPECT_TRUE(commit_of(0).endpoint_candidate);
    EXPECT_TRUE(commit_of(2).endpoint_candidate);
    EXPECT_FALSE(commit_of(1).endpoint_candidate) << "reordered, not newer";
}

// The age rules are WireGuard's: strictly older than 120 s on send and
// 165 s on receive, initiator only (decision 0031).
TEST(SessionsTest, RekeyWantedByAgeOnlyForTheInitiatorPastTheLimits)
{
    Link l;
    (void)l.handshake(t0);
    RcuReadLock const lock;
    auto send_at = [&](SessionTable& t, MonoTime now) {
        Tx tx(ipv4_packet(40));
        return t.encrypt(peer0, std::span{&tx.pkt, 1}, mtu, now);
    };
    EXPECT_FALSE(send_at(*l.a.table, t0 + (120 * ns_per_s)).rekey_wanted) << "exactly 120 s";
    EXPECT_TRUE(send_at(*l.a.table, t0 + (120 * ns_per_s) + 1).rekey_wanted);
    // Receive side: past 165 s, initiator only.
    Tx tx(ipv4_packet(40));
    MonoTime const t165 = t0 + (165 * ns_per_s) + 1;
    ASSERT_EQ(l.b.table->encrypt(peer0, std::span{&tx.pkt, 1}, mtu, t165).status,
              SendStatus::no_usable_keypair); // b has not confirmed yet: it is in next
    (void)send_one(*l.a.table, *l.b.table, {}, t0);
    Tx tx2(ipv4_packet(40));
    ASSERT_EQ(l.b.table->encrypt(peer0, std::span{&tx2.pkt, 1}, mtu, t165).status, SendStatus::ok);
    EXPECT_FALSE(l.b.table->encrypt(peer0, std::span{&tx2.pkt, 1}, mtu, t165).rekey_wanted)
        << "the responder never asks on send";
    auto rx = l.a.table->decrypt(tx2.wire(), t165);
    ASSERT_TRUE(rx.has_value());
    EXPECT_TRUE(l.a.table->commit(*rx, t165).rekey_wanted);
}

TEST(SessionsTest, RekeyWantedAtExactly165SecondsIsNotYet)
{
    Link l;
    (void)l.handshake(t0);
    RcuReadLock const lock;
    (void)send_one(*l.a.table, *l.b.table, {}, t0); // b confirms: current
    Tx tx(ipv4_packet(40));
    MonoTime const t165 = t0 + (165 * ns_per_s);
    ASSERT_EQ(l.b.table->encrypt(peer0, std::span{&tx.pkt, 1}, mtu, t165).status, SendStatus::ok);
    auto rx = l.a.table->decrypt(tx.wire(), t165);
    ASSERT_TRUE(rx.has_value());
    EXPECT_FALSE(l.a.table->commit(*rx, t165).rekey_wanted);
}

// The message rule is WireGuard's: either side, once the next counter is
// past REKEY_AFTER_MESSAGES (decision 0031).
TEST(SessionsTest, RekeyWantedByMessagesOnEitherSidePastTheLimit)
{
    Link l;
    auto [ka, kb] = l.handshake(t0);
    RcuReadLock const lock;
    (void)send_one(*l.a.table, *l.b.table, {}, t0); // b confirms: current
    auto send = [&](SessionTable& t) {
        Tx tx(ipv4_packet(40));
        auto const r = t.encrypt(peer0, std::span{&tx.pkt, 1}, mtu, t0);
        EXPECT_EQ(r.status, SendStatus::ok);
        return r.rekey_wanted;
    };
    for (Keypair* k : {ka, kb}) {
        SessionTable& t = k == ka ? *l.a.table : *l.b.table;
        k->send_counter.store(proto::rekey_after_messages - 1, std::memory_order_relaxed);
        EXPECT_FALSE(send(t)) << "sends counter 2^60 - 1: the next is 2^60, not past it";
        EXPECT_TRUE(send(t)) << "sends counter 2^60: the next is past it";
    }
}

// §5 counter blocks: a batch reserves its counters with one atomic add and
// assigns them in order; the reserved block must be entirely below the limit.
TEST(SessionsTest, BatchUsesConsecutiveCountersAndRespectsTheLimit)
{
    Link l;
    auto [ka, kb] = l.handshake(t0);
    RcuReadLock const lock;
    std::vector<std::unique_ptr<Tx>> txs;
    std::vector<TxPacket> batch;
    for (int i = 0; i < 8; ++i) {
        txs.push_back(std::make_unique<Tx>(ipv4_packet(40)));
        batch.push_back(txs.back()->pkt);
    }
    ASSERT_EQ(l.a.table->encrypt(peer0, batch, mtu, t0).status, SendStatus::ok);
    for (usize i = 0; i < 8; ++i) {
        auto const v = proto::DataView::parse(std::span{txs[i]->buf}.first(batch[i].wire_len));
        ASSERT_TRUE(v.has_value());
        EXPECT_EQ(v->counter(), u64{i});
    }
    // Near the limit: a block that would reach REJECT_AFTER_MESSAGES fails.
    ka->send_counter.store(proto::reject_after_messages - 8, std::memory_order_relaxed);
    EXPECT_EQ(l.a.table->encrypt(peer0, batch, mtu, t0).status, SendStatus::ok)
        << "counters up to REJECT - 1";
    EXPECT_EQ(l.a.table->encrypt(peer0, std::span{batch}.first(1), mtu, t0).status,
              SendStatus::no_usable_keypair);
    // §10.3: 64-bit counters on every build, including i386.
    ka->send_counter.store((u64{1} << 32U) + 5, std::memory_order_relaxed);
    ASSERT_EQ(l.a.table->encrypt(peer0, std::span{batch}.first(1), mtu, t0).status, SendStatus::ok);
    auto const v = proto::DataView::parse(std::span{txs[0]->buf}.first(batch[0].wire_len));
    EXPECT_EQ(v->counter(), (u64{1} << 32U) + 5);
    auto rx = l.b.table->decrypt(std::span{txs[0]->buf}.first(batch[0].wire_len), t0);
    ASSERT_TRUE(rx.has_value());
    EXPECT_EQ(rx->counter, (u64{1} << 32U) + 5);
}

// Feature 5 §5.2: blocks reserved in order on one thread and sealed on
// others carry their own counters, and decrypt and commit in order; a block
// that would reach REJECT_AFTER_MESSAGES is refused and says so.
TEST(SessionsTest, ReservedBlocksSealOnHelpers)
{
    Link l;
    auto [ka, kb] = l.handshake(t0);
    constexpr usize blocks = 16;
    constexpr usize per_block = 5;
    std::vector<std::unique_ptr<Tx>> txs;
    std::vector<TxPacket> pkts;
    for (usize i = 0; i < blocks * per_block; ++i) {
        txs.push_back(std::make_unique<Tx>(ipv4_packet(40 + i)));
        pkts.push_back(txs.back()->pkt);
    }
    std::vector<TxBlock> reserved;
    {
        RcuReadLock const lock;
        for (usize b = 0; b < blocks; ++b) {
            reserved.push_back(l.a.table->reserve(peer0, per_block, t0));
            ASSERT_NE(reserved.back().keypair, nullptr);
            EXPECT_EQ(reserved.back().first, b * per_block);
        }
    }
    std::vector<std::thread> helpers;
    constexpr usize threads = 4;
    helpers.reserve(threads);
    for (usize h = 0; h < threads; ++h) {
        helpers.emplace_back([&, h] {
            RcuThread const rcu;
            RcuReadLock const lock;
            for (usize b = h; b < blocks; b += threads) {
                SessionTable::seal(reserved[b], std::span{pkts}.subspan(b * per_block, per_block),
                                   mtu);
            }
        });
    }
    for (auto& t : helpers) {
        t.join();
    }
    RcuReadLock const lock;
    for (usize i = 0; i < pkts.size(); ++i) {
        auto rx = l.b.table->decrypt(std::span{txs[i]->buf}.first(pkts[i].wire_len), t0);
        ASSERT_TRUE(rx.has_value()) << i;
        EXPECT_EQ(rx->counter, i);
        EXPECT_EQ(l.b.table->commit(*rx, t0).kind, CommitKind::deliver) << i;
    }
    ka->send_counter.store(proto::reject_after_messages - 4, std::memory_order_relaxed);
    auto const late = l.a.table->reserve(peer0, per_block, t0);
    EXPECT_EQ(late.keypair, nullptr);
    EXPECT_TRUE(late.at_limit);
}

// §10.2 nonce uniqueness: across many keypairs and rekeys, send ≠ receive
// key, and no (key, nonce) pair is used twice by both sides together.
TEST(SessionsTest, NoKeyNonceReuseAcrossDirectionsAndRekeys)
{
    Link l;
    std::set<std::pair<std::vector<u8>, u64>> used;
    for (int round = 0; round < 20; ++round) {
        MonoTime const now = t0 + (static_cast<i64>(round) * 121 * ns_per_s);
        auto [ka, kb] = l.handshake(now);
        ASSERT_FALSE(std::ranges::equal(ka->send_key.bytes(), ka->recv_key.bytes()));
        (void)send_one(*l.a.table, *l.b.table, {}, now);
        for (int i = 0; i < 5; ++i) {
            for (auto* side : {l.a.table.get(), l.b.table.get()}) {
                RcuReadLock const lock;
                Tx tx(ipv4_packet(40));
                ASSERT_EQ(side->encrypt(peer0, std::span{&tx.pkt, 1}, mtu, now).status,
                          SendStatus::ok);
                auto const v = proto::DataView::parse(tx.wire());
                Keypair const* k = side->slots(peer0).current;
                std::vector<u8> const key_bytes(k->send_key.bytes().begin(),
                                                k->send_key.bytes().end());
                EXPECT_TRUE(used.emplace(key_bytes, v->counter()).second);
            }
        }
    }
}

// §10.3: keys are cleared with a non-elidable zeroize. Freed slab memory is
// inspected directly after reclamation: every byte of the keypair is zero.
TEST(SessionsTest, RetiredKeypairMemoryIsZeroAfterReclamation)
{
    Link l;
    auto [ka, kb] = l.handshake(t0);
    // The keypair's whole slot, read as bytes (also after its lifetime ends:
    // the slab memory itself is what this test inspects).
    auto const raw = std::as_bytes(std::span<Keypair const>(ka, 1));
    auto const zero = [](std::byte b) {
        return b == std::byte{0};
    };
    ASSERT_FALSE(std::ranges::all_of(raw, zero));
    {
        RcuReadLock const lock;
        l.a.table->retire_all(peer0);
        // Still inside a read-side section: the keys must still be intact.
        EXPECT_TRUE(std::ranges::equal(ka->send_key.bytes(), key(1).bytes()))
            << "zeroized before the grace period ended";
    }
    l.a.table->wait_until_reclaimed();
    EXPECT_TRUE(std::ranges::all_of(raw, zero));
}

// §10.3 reclamation stress: threads keep encrypting with the current keypair
// while another thread rekeys and retires keypairs. Under ASan and TSan, no
// thread reads freed memory, and no packet is encrypted under a zero key
// (each packet decrypts at the receiver).
TEST(SessionsTest, ReclamationStress)
{
    Link l;
    (void)l.handshake(t0);
    (void)send_one(*l.a.table, *l.b.table, {}, t0);
    std::atomic<bool> stop{false};
    std::atomic<u64> sent{0};
    std::atomic<u64> bad{0};
    // Each sender encrypts at a and decrypts at b. A keypair zeroized too
    // early would encrypt under an all-zero key, and b would report
    // auth_failed. (unknown_index is expected: b retires its side of old
    // keypairs as new handshakes replace them.)
    auto sender = [&] {
        RcuThread const rcu;
        while (!stop.load(std::memory_order_relaxed)) {
            RcuReadLock const lock;
            Tx tx(ipv4_packet(40));
            if (l.a.table->encrypt(peer0, std::span{&tx.pkt, 1}, mtu, t0).status !=
                SendStatus::ok) {
                continue;
            }
            sent.fetch_add(1, std::memory_order_relaxed);
            auto const rx = l.b.table->decrypt(tx.wire(), t0);
            if (!rx && rx.error() == RxDrop::auth_failed) {
                bad.fetch_add(1);
            }
        }
    };
    std::vector<std::thread> ts;
    ts.reserve(3);
    for (int i = 0; i < 3; ++i) {
        ts.emplace_back(sender);
    }
    // Rekeying in a tight loop retires keypairs faster than grace periods
    // end, so installs can find the slab full (§4.3: the handshake fails
    // cleanly). The loop then does what a caller would: waits and retries.
    int full = 0;
    for (int r = 0; r < 200; ++r) {
        for (;;) {
            auto const [ka, kb] = l.try_handshake(t0); // a: previous retired, current replaced
            if (ka != nullptr && kb != nullptr) {
                break;
            }
            ++full;
            l.a.table->wait_until_reclaimed();
            l.b.table->wait_until_reclaimed();
        }
        if (r % 50 == 0) {
            l.a.table->retire_all(peer0);
        }
    }
    RecordProperty("installs_refused_while_full", full);
    stop.store(true);
    for (auto& t : ts) {
        t.join();
    }
    EXPECT_EQ(bad.load(), 0U);
    EXPECT_GT(sent.load(), 0U);
}

} // namespace
} // namespace styx::session
