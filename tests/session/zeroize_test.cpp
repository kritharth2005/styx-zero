// Every intermediate secret of the handshake is zeroed on every exit path,
// success and error (owner requirement for M3; §2.2 "zero E_priv, C, H, every
// k, and τ"; invariant 6). The Noise functions keep all temporaries in a
// Scratch and must leave it all zero whatever happens.
#include "styx/session/noise.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/secret.hpp"
#include "styx/crypto/x25519.hpp"
#include "styx/proto/constants.hpp"
#include "styx/proto/messages.hpp"
#include "styx/session/tai64n.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <span>
#include <utility>

namespace styx::session {
namespace {

std::array<u8, 32> key_of(u8 tag)
{
    std::array<u8, 32> k{};
    k.fill(tag);
    return k;
}

bool zero(std::span<u8 const> s)
{
    return std::ranges::all_of(s, [](u8 b) { return b == 0; });
}

bool state_zero(InitiatorState const& s)
{
    return zero(s.chaining_key.bytes()) && zero(s.hash.bytes()) &&
           zero(s.ephemeral_private.bytes());
}

bool state_zero(ResponderState const& s)
{
    return zero(s.chaining_key.bytes()) && zero(s.hash.bytes());
}

// u = 0: X25519 with it gives an all-zero result for every scalar.
constexpr crypto::X25519PublicKey low_order{};

struct Fixture : ::testing::Test {
    StaticIdentity ini = StaticIdentity::from_private(key_of(1));
    StaticIdentity rsp = StaticIdentity::from_private(key_of(2));
    PeerKeys ini_side; // the responder, as the initiator knows it
    PeerKeys rsp_side; // the initiator, as the responder knows it
    Scratch scratch;
    Tai64n ts = tai64n(WallTime{.unix_seconds = 1'800'000'000, .nanoseconds = 0});

    void SetUp() override
    {
        ASSERT_TRUE(make_peer_keys(ini_side, ini, rsp.public_key, key_of(9)).has_value());
        ASSERT_TRUE(make_peer_keys(rsp_side, rsp, ini.public_key, key_of(9)).has_value());
    }

    std::array<u8, proto::initiation_size> message1(InitiatorState& st)
    {
        std::array<u8, proto::initiation_size> m{};
        crypto::SecretKey32 const eph{key_of(3)};
        EXPECT_TRUE(create_initiation(m, st, ini, ini_side, eph, 11, ts, scratch).has_value());
        EXPECT_TRUE(scratch.secrets_zero());
        return m;
    }

    // Consumes message 1 and builds message 2.
    std::array<u8, proto::response_size> message2(std::array<u8, proto::initiation_size> const& m1)
    {
        auto const view = proto::InitiationView::parse(m1).value();
        ResponderState rs;
        EXPECT_TRUE(consume_initiation_static(rs, view, rsp, scratch).has_value());
        EXPECT_TRUE(scratch.secrets_zero());
        EXPECT_TRUE(consume_initiation_timestamp(rs, view, rsp_side, scratch).has_value());
        EXPECT_TRUE(scratch.secrets_zero());
        std::array<u8, proto::response_size> m{};
        Session s;
        std::ranges::copy(key_of(4), scratch.ephemeral.mutable_bytes().begin());
        EXPECT_TRUE(create_response(m, s, rs, rsp_side, 22, scratch).has_value());
        EXPECT_TRUE(scratch.secrets_zero());
        EXPECT_TRUE(state_zero(rs));
        return m;
    }
};

TEST_F(Fixture, SuccessPathsLeaveScratchZero)
{
    InitiatorState st;
    auto const m2 = message2(message1(st));
    Session s;
    ASSERT_TRUE(
        consume_response(s, st, proto::ResponseView::parse(m2).value(), ini, ini_side, scratch)
            .has_value());
    EXPECT_TRUE(scratch.secrets_zero());
    EXPECT_TRUE(state_zero(st)) << "§2.2: E_priv, C and H are zeroed after the split";
    EXPECT_FALSE(st.active);
}

TEST_F(Fixture, CreateInitiationAllZeroDh)
{
    PeerKeys bad;
    bad.remote_static = low_order;
    InitiatorState st;
    std::array<u8, proto::initiation_size> m{};
    crypto::SecretKey32 const eph{key_of(3)};
    auto const r = create_initiation(m, st, ini, bad, eph, 11, ts, scratch);
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error(), HandshakeError::all_zero_dh);
    EXPECT_TRUE(scratch.secrets_zero());
    EXPECT_TRUE(state_zero(st));
    EXPECT_FALSE(st.active);
}

TEST_F(Fixture, ConsumeStaticErrors)
{
    InitiatorState st;
    auto m1 = message1(st);

    auto tampered = m1;
    tampered[proto::layout::init_encrypted_static] ^= 1U;
    ResponderState rs;
    auto r =
        consume_initiation_static(rs, proto::InitiationView::parse(tampered).value(), rsp, scratch);
    EXPECT_EQ(r.error(), HandshakeError::decryption_failed);
    EXPECT_TRUE(scratch.secrets_zero());
    EXPECT_TRUE(state_zero(rs));

    auto low = m1;
    std::ranges::copy(low_order, low.begin() + proto::layout::init_ephemeral);
    r = consume_initiation_static(rs, proto::InitiationView::parse(low).value(), rsp, scratch);
    EXPECT_EQ(r.error(), HandshakeError::all_zero_dh);
    EXPECT_TRUE(scratch.secrets_zero());
    EXPECT_TRUE(state_zero(rs));
}

TEST_F(Fixture, ConsumeTimestampError)
{
    InitiatorState st;
    auto m1 = message1(st);
    m1[proto::layout::init_encrypted_timestamp] ^= 1U;
    auto const view = proto::InitiationView::parse(m1).value();
    ResponderState rs;
    ASSERT_TRUE(consume_initiation_static(rs, view, rsp, scratch).has_value());
    auto const r = consume_initiation_timestamp(rs, view, rsp_side, scratch);
    EXPECT_EQ(r.error(), HandshakeError::decryption_failed);
    EXPECT_TRUE(scratch.secrets_zero());
    EXPECT_TRUE(state_zero(rs));
}

TEST_F(Fixture, CreateResponseAllZeroDhWipesStateAndEphemeral)
{
    InitiatorState st;
    auto const m1 = message1(st); // the view borrows it
    auto const view = proto::InitiationView::parse(m1).value();
    ResponderState rs;
    ASSERT_TRUE(consume_initiation_static(rs, view, rsp, scratch).has_value());
    ASSERT_TRUE(consume_initiation_timestamp(rs, view, rsp_side, scratch).has_value());
    rs.remote_ephemeral = low_order; // forces DH(E_r, E_i) = 0
    std::ranges::copy(key_of(4), scratch.ephemeral.mutable_bytes().begin());
    std::array<u8, proto::response_size> m{};
    Session s;
    auto const r = create_response(m, s, rs, rsp_side, 22, scratch);
    EXPECT_EQ(r.error(), HandshakeError::all_zero_dh);
    EXPECT_TRUE(scratch.secrets_zero()) << "the responder's ephemeral too";
    EXPECT_TRUE(state_zero(rs));
}

// A failed message 2 leaves the pending state byte for byte as it was.
TEST_F(Fixture, ConsumeResponseErrorsKeepThePendingState)
{
    InitiatorState st;
    auto const m2 = message2(message1(st));
    std::array<u8, 32> c{};
    std::array<u8, 32> h{};
    std::array<u8, 32> e{};
    std::ranges::copy(st.chaining_key.bytes(), c.begin());
    std::ranges::copy(st.hash.bytes(), h.begin());
    std::ranges::copy(st.ephemeral_private.bytes(), e.begin());

    auto tampered = m2;
    tampered[proto::layout::resp_encrypted_nothing] ^= 1U;
    auto low = m2;
    std::ranges::copy(low_order, low.begin() + proto::layout::resp_ephemeral);

    for (auto const& [bad, err] : {std::pair{tampered, HandshakeError::decryption_failed},
                                   std::pair{low, HandshakeError::all_zero_dh}}) {
        Session s;
        auto const r = consume_response(s, st, proto::ResponseView::parse(bad).value(), ini,
                                        ini_side, scratch);
        ASSERT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), err);
        EXPECT_TRUE(scratch.secrets_zero());
        EXPECT_TRUE(std::ranges::equal(st.chaining_key.bytes(), c));
        EXPECT_TRUE(std::ranges::equal(st.hash.bytes(), h));
        EXPECT_TRUE(std::ranges::equal(st.ephemeral_private.bytes(), e));
        EXPECT_TRUE(st.active);
        EXPECT_TRUE(zero(s.send_key.bytes()) && zero(s.recv_key.bytes()));
    }

    Session s;
    EXPECT_TRUE(
        consume_response(s, st, proto::ResponseView::parse(m2).value(), ini, ini_side, scratch)
            .has_value());
}

TEST(MakePeerKeysTest, RejectsALowOrderPeerKey)
{
    auto const me = StaticIdentity::from_private(key_of(1));
    PeerKeys keys;
    EXPECT_EQ(make_peer_keys(keys, me, low_order, key_of(0)).error(), HandshakeError::all_zero_dh);
    EXPECT_TRUE(zero(keys.static_static.bytes()));
}

} // namespace
} // namespace styx::session
