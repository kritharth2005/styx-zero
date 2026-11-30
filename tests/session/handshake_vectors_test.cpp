// K1 closure (decision 0007): the hand-written C++ handshake reproduces every
// handshake golden vector (tests/vectors/handshake_*.json) byte for byte, and
// (M4) the data path reproduces every data-packet golden vector, driven through
// the real HandshakeEngine with the vectors' keys, PSK, ephemerals, indices, clock, cookie secret,
// cookie-reply nonce and source.
#include "styx/session/handshake.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/secret.hpp"
#include "styx/proto/constants.hpp"
#include "styx/session/allowed_ips.hpp"
#include "styx/session/cookie.hpp"
#include "styx/session/noise.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/rcu.hpp"
#include "styx/session/sessions.hpp"
#include "styx/session/tai64n.hpp"

#include "../crypto/test_hex.hpp"
#include "handshake_cookie.hpp"
#include "handshake_psk_nonzero.hpp"
#include "handshake_psk_zero.hpp"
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

using test::hex;
using test::hex_array;

std::vector<u8> v(std::span<u8 const> s)
{
    return {s.begin(), s.end()};
}

// The fields every handshake vector has, gathered from one generated namespace.
struct Common {
    std::string_view ini_priv, ini_pub, rsp_priv, rsp_pub, psk;
    i64 wall_s;
    u32 wall_ns;
    std::string_view resp_eph, resp_msg, t1, t2;
    u64 resp_index;
};

// A macro: the only way to pick the same fields from different generated
// namespaces.
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#define STYX_COMMON(ns)                                                                            \
    Common                                                                                         \
    {                                                                                              \
        .ini_priv = ns::identities__initiator_static_private,                                      \
        .ini_pub = ns::identities__initiator_static_public,                                        \
        .rsp_priv = ns::identities__responder_static_private,                                      \
        .rsp_pub = ns::identities__responder_static_public, .psk = ns::psk,                        \
        .wall_s = static_cast<i64>(ns::wall_clock__unix_seconds),                                  \
        .wall_ns = static_cast<u32>(ns::wall_clock__nanoseconds),                                  \
        .resp_eph = ns::response__responder_ephemeral_private, .resp_msg = ns::response__message,  \
        .t1 = ns::transport_keys__T1_initiator_send,                                               \
        .t2 = ns::transport_keys__T2_initiator_receive, .resp_index = ns::response__sender_index   \
    }

struct Rig {
    RcuThread rcu; // installing keypairs may retire others through call_rcu
    // Each engine draws its rate limiter's hash key when constructed.
    test::QueueRandom ini_rng{{std::vector<u8>(16, 1)}};
    test::QueueRandom rsp_rng{{std::vector<u8>(16, 2)}};
    test::TestTables ini_idx;
    test::TestTables rsp_idx;
    HandshakeEngine ini;
    HandshakeEngine rsp;
    PeerId ini_peer{}; // the responder, at the initiator
    PeerId rsp_peer{}; // the initiator, at the responder

    explicit Rig(Common const& c)
        : ini(HandshakeEngine::create(StaticIdentity::from_private(hex_array<32>(c.ini_priv)),
                                      HandshakeConfig{}, ini_rng, ini_idx.table, *ini_idx.sessions)
                  .value())
        , rsp(HandshakeEngine::create(StaticIdentity::from_private(hex_array<32>(c.rsp_priv)),
                                      HandshakeConfig{}, rsp_rng, rsp_idx.table, *rsp_idx.sessions)
                  .value())
    {
        EXPECT_EQ(v(ini.public_key()), hex(c.ini_pub));
        EXPECT_EQ(v(rsp.public_key()), hex(c.rsp_pub));
        auto const psk = hex_array<32>(c.psk);
        ini_peer = ini.add_peer(hex_array<32>(c.rsp_pub), psk).value();
        rsp_peer = rsp.add_peer(hex_array<32>(c.ini_pub), psk).value();
    }
};

void finish(Rig& r, Common const& c, std::vector<u8> const& msg1, SourceAddress const& src,
            bool under_load, MonoTime now)
{
    // Responder: message 2 with the vector's ephemeral and index.
    r.rsp_rng.push(hex(c.resp_eph));
    r.rsp_idx.push(static_cast<u32>(c.resp_index));
    auto out = r.rsp.on_initiation(msg1, src, under_load, now);
    ASSERT_EQ(out.kind, Outcome::Kind::send_response) << static_cast<int>(out.reason);
    EXPECT_EQ(v(out.response), hex(c.resp_msg));
    EXPECT_EQ(out.peer, r.rsp_peer);
    ASSERT_NE(out.keypair, nullptr);
    EXPECT_EQ(v(out.keypair->send_key.bytes()), hex(c.t2));
    EXPECT_EQ(v(out.keypair->recv_key.bytes()), hex(c.t1));
    EXPECT_FALSE(out.keypair->we_initiated);
    EXPECT_EQ(r.rsp_idx.sessions->slots(r.rsp_peer).next, out.keypair) << "§4.2: responder → next";

    // Initiator: consumes message 2.
    auto done = r.ini.on_response(out.response, src, false, now);
    ASSERT_EQ(done.kind, Outcome::Kind::session_established) << static_cast<int>(done.reason);
    EXPECT_EQ(done.peer, r.ini_peer);
    ASSERT_NE(done.keypair, nullptr);
    EXPECT_EQ(v(done.keypair->send_key.bytes()), hex(c.t1));
    EXPECT_EQ(v(done.keypair->recv_key.bytes()), hex(c.t2));
    EXPECT_TRUE(done.keypair->we_initiated);
    EXPECT_TRUE(done.needs_confirmation);
    EXPECT_EQ(done.keypair->remote_index, c.resp_index);
    EXPECT_EQ(out.keypair->local_index, c.resp_index);
    EXPECT_EQ(r.ini_idx.sessions->slots(r.ini_peer).current, done.keypair)
        << "§4.2: initiator → current";

    EXPECT_EQ(r.ini_rng.pending(), 0U);
    EXPECT_EQ(r.rsp_rng.pending(), 0U);
    EXPECT_TRUE(r.ini.scratch_wiped());
    EXPECT_TRUE(r.rsp.scratch_wiped());
}

// M4 done-when: the data-packet vectors. After the handshake, each side's
// installed keypair encrypts the vector's inner packet into exactly the
// vector's datagram (header, counter, padding, ciphertext and tag), and the
// other side decrypts and commits it back to the inner packet. The
// initiator's keepalive comes first and promotes the responder's keypair from
// next to current, so the responder can then send (§4.2).
template <typename DataList>
void check_data(Rig& r, DataList const& data, u32 mtu, MonoTime now)
{
    auto const v4 = IpPrefix::parse("0.0.0.0/0");
    auto const v6 = IpPrefix::parse("::/0");
    ASSERT_TRUE(v4.has_value() && v6.has_value());
    auto const everything = std::array{v4.value_or(IpPrefix{}), v6.value_or(IpPrefix{})};
    ASSERT_TRUE(r.ini_idx.sessions->set_allowed_ips(r.ini_peer, everything));
    ASSERT_TRUE(r.rsp_idx.sessions->set_allowed_ips(r.rsp_peer, everything));
    int checked = 0;
    for (auto const& d : data) {
        bool const from_ini = d.direction == "initiator_to_responder";
        auto& tx = from_ini ? *r.ini_idx.sessions : *r.rsp_idx.sessions;
        auto& rx = from_ini ? *r.rsp_idx.sessions : *r.ini_idx.sessions;
        PeerId const to = from_ini ? r.ini_peer : r.rsp_peer;

        auto const inner = hex(d.inner_packet);
        std::vector<u8> buf(SessionTable::tx_buffer_size(inner.size()), 0);
        std::ranges::copy(inner, buf.begin() + proto::data_header_size);
        TxPacket pkt{.buffer = buf, .inner_len = static_cast<u32>(inner.size())};

        RcuReadLock const lock;
        ASSERT_EQ(tx.encrypt(to, std::span{&pkt, 1}, mtu, now).status, SendStatus::ok) << d.note;
        auto const wire = std::span{buf}.first(pkt.wire_len);
        EXPECT_EQ(v(wire), hex(d.message)) << d.note;
        EXPECT_EQ(pkt.wire_len, 32 + d.padded_plaintext_length) << d.note;

        auto const got = rx.decrypt(wire, now);
        ASSERT_TRUE(got.has_value()) << d.note;
        EXPECT_EQ(got->counter, d.counter) << d.note;
        auto const c = rx.commit(*got, now);
        if (inner.empty()) {
            EXPECT_EQ(c.kind, CommitKind::keepalive) << d.note;
        } else {
            ASSERT_EQ(c.kind, CommitKind::deliver)
                << d.note << " reason " << static_cast<int>(c.reason);
            EXPECT_EQ(v(c.packet), inner) << d.note;
        }
        ++checked;
    }
    EXPECT_EQ(checked, 6);
}

void run_psk_case(Common const& c, std::string_view eph, u64 index, std::string_view msg,
                  void (*data)(Rig&, MonoTime))
{
    Rig r(c);
    MonoTime const now{5 * ns_per_s};
    r.ini_rng.push(hex(eph));
    r.ini_idx.push(static_cast<u32>(index));
    auto const msg1 = r.ini.create_initiation(
        r.ini_peer, now, WallTime{.unix_seconds = c.wall_s, .nanoseconds = c.wall_ns});
    ASSERT_TRUE(msg1.has_value());
    EXPECT_EQ(v(*msg1), hex(msg));
    finish(r, c, v(*msg1), SourceAddress::v4({192, 0, 2, 1}, 51820), false, now);
    data(r, now);
}

TEST(HandshakeVectorsTest, PskZero)
{
    namespace z = vectors::handshake_psk_zero;
    run_psk_case(STYX_COMMON(z), z::initiation__initiator_ephemeral_private,
                 z::initiation__sender_index, z::initiation__message, [](Rig& r, MonoTime now) {
                     check_data(r, z::data, static_cast<u32>(z::mtu), now);
                 });
}

TEST(HandshakeVectorsTest, PskNonzero)
{
    namespace n = vectors::handshake_psk_nonzero;
    run_psk_case(STYX_COMMON(n), n::initiation__initiator_ephemeral_private,
                 n::initiation__sender_index, n::initiation__message, [](Rig& r, MonoTime now) {
                     check_data(r, n::data, static_cast<u32>(n::mtu), now);
                 });
}

// Responder under load: message 1 without a cookie gets the vector's cookie
// reply; the initiator stores the cookie and retries at the same wall clock
// (so the Styx rule steps the timestamp), with mac2; the responder accepts.
TEST(HandshakeVectorsTest, CookieFlow)
{
    namespace k = vectors::handshake_cookie;
    Common const c = STYX_COMMON(k);
    Rig r(c);
    MonoTime const now{7 * ns_per_s};
    WallTime const wall{.unix_seconds = c.wall_s, .nanoseconds = c.wall_ns};
    auto const src_ip = hex_array<4>("c0000201"); // 192.0.2.1
    ASSERT_EQ(k::cookie_reply__source_ip, "192.0.2.1");
    auto const src = SourceAddress::v4(src_ip, static_cast<u16>(k::cookie_reply__source_port));

    r.ini_rng.push(hex(k::initiation_without_cookie__initiator_ephemeral_private));
    r.ini_idx.push(static_cast<u32>(k::initiation_without_cookie__sender_index));
    auto const first = r.ini.create_initiation(r.ini_peer, now, wall);
    ASSERT_TRUE(first.has_value());
    EXPECT_EQ(v(*first), hex(k::initiation_without_cookie__message));

    // The responder draws its cookie secret R (first use), then the nonce.
    r.rsp_rng.push(hex(k::cookie_reply__cookie_secret));
    r.rsp_rng.push(hex(k::cookie_reply__nonce));
    auto const reply = r.rsp.on_initiation(*first, src, true, now);
    ASSERT_EQ(reply.kind, Outcome::Kind::send_cookie_reply);
    EXPECT_EQ(v(reply.cookie_reply), hex(k::cookie_reply__message));
    EXPECT_EQ(r.rsp.dh_operations(), 0U) << "a cookie reply must cost no DH";

    auto const stored = r.ini.on_cookie_reply(reply.cookie_reply, now);
    EXPECT_EQ(stored.kind, Outcome::Kind::cookie_stored);

    r.ini_rng.push(hex(k::initiation_with_cookie__initiator_ephemeral_private));
    r.ini_idx.push(static_cast<u32>(k::initiation_with_cookie__sender_index));
    auto const retry = r.ini.create_initiation(r.ini_peer, now, wall);
    ASSERT_TRUE(retry.has_value());
    EXPECT_EQ(v(*retry), hex(k::initiation_with_cookie__message));
    EXPECT_EQ(r.ini.timestamps(r.ini_peer).last_sent(),
              std::optional{hex_array<12>(k::initiation_with_cookie__timestamp_tai64n)});

    finish(r, c, v(*retry), src, true, now);
}

// The initiator's state after message 1 matches the vector's chaining key and
// hash (checked at the Noise layer, where the state is visible).
TEST(HandshakeVectorsTest, InitiatorStateAfterMessage1)
{
    namespace z = vectors::handshake_psk_zero;
    auto const local =
        StaticIdentity::from_private(hex_array<32>(z::identities__initiator_static_private));
    PeerKeys peer;
    ASSERT_TRUE(make_peer_keys(peer, local, hex_array<32>(z::identities__responder_static_public),
                               hex_array<32>(z::psk))
                    .has_value());
    crypto::SecretKey32 const eph{hex_array<32>(z::initiation__initiator_ephemeral_private)};
    std::array<u8, proto::initiation_size> msg{};
    InitiatorState st;
    Scratch scratch;
    ASSERT_TRUE(create_initiation(msg, st, local, peer, eph,
                                  static_cast<u32>(z::initiation__sender_index),
                                  hex_array<12>(z::initiation__timestamp_tai64n), scratch)
                    .has_value());
    EXPECT_EQ(v(st.chaining_key.bytes()), hex(z::initiation__chaining_key_after));
    EXPECT_EQ(v(st.hash.bytes()), hex(z::initiation__hash_after));
    auto const expected = hex(z::initiation__message);
    EXPECT_EQ(v(std::span{msg}.first(116)), v(std::span{expected}.first(116)));
    EXPECT_TRUE(scratch.secrets_zero());
}

} // namespace
} // namespace styx::session
