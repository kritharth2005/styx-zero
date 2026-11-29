// The responder pipeline (feature 1 §3): order of the checks under load
// (mac1 → cookie → rate limit → DH), the timestamp and flood rules, and that
// a forged message 2 does not cancel a pending handshake.
#include "styx/session/handshake.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/secret.hpp"
#include "styx/proto/constants.hpp"
#include "styx/proto/messages.hpp"
#include "styx/session/cookie.hpp"
#include "styx/session/noise.hpp"
#include "styx/session/random.hpp"
#include "styx/session/tai64n.hpp"

#include "test_support.hpp"

#include <gtest/gtest.h>

#include <array>
#include <vector>

namespace styx::session {
namespace {

std::array<u8, 32> key_of(u8 tag)
{
    std::array<u8, 32> k{};
    k.fill(tag);
    k[0] = 0x40; // any 32 bytes are a valid X25519 private key (clamped)
    return k;
}

constexpr std::array<u8, 32> no_psk{};

// An initiator and a responder that know each other. The randomness is the
// system's: these tests check behaviour, not bytes, except where they count
// the responder's draws.
struct Pair {
    SystemRandom ini_rng;
    test::QueueRandom rsp_rng{{std::vector<u8>(16, 7)}}; // the rate limiter's key
    test::QueueIndices ini_idx;
    test::QueueIndices rsp_idx;
    HandshakeEngine ini{StaticIdentity::from_private(key_of(1)), HandshakeConfig{}, ini_rng,
                        ini_idx};
    HandshakeEngine rsp{StaticIdentity::from_private(key_of(2)), HandshakeConfig{}, rsp_rng,
                        rsp_idx};
    PeerId to_rsp = ini.add_peer(rsp.public_key(), no_psk).value();
    PeerId to_ini = rsp.add_peer(ini.public_key(), no_psk).value();
    WallTime wall{.unix_seconds = 1'800'000'000, .nanoseconds = 0};

    // A fresh, valid message 1 (each call steps the timestamp).
    std::array<u8, proto::initiation_size> initiation(MonoTime now)
    {
        return ini.create_initiation(to_rsp, now, wall).value();
    }

    // The responder's randomness for one accepted initiation (its ephemeral).
    void expect_response() { rsp_rng.push(std::vector<u8>(32, 9)); }

    // Under load: the initiator gets a cookie from the responder, so its next
    // initiations carry a valid mac2 and reach the rate limiter. The
    // responder's cookie secret R is drawn on the first call only.
    void obtain_cookie(SourceAddress const& from, MonoTime now)
    {
        if (!cookie_secret_drawn) {
            rsp_rng.push(std::vector<u8>(32, 3));
            cookie_secret_drawn = true;
        }
        rsp_rng.push(std::vector<u8>(24, 4)); // the reply's nonce
        auto const reply = rsp.on_initiation(initiation(now), from, true, now);
        ASSERT_EQ(reply.kind, Outcome::Kind::send_cookie_reply);
        ASSERT_EQ(ini.on_cookie_reply(reply.cookie_reply, now).kind, Outcome::Kind::cookie_stored);
    }
    bool cookie_secret_drawn = false;
};

SourceAddress const src = SourceAddress::v4({198, 51, 100, 7}, 40000);
MonoTime const t0{100 * ns_per_s};

TEST(PipelineTest, NotUnderLoadAValidInitiationGetsAResponse)
{
    Pair p;
    p.expect_response();
    auto const out = p.rsp.on_initiation(p.initiation(t0), src, false, t0);
    ASSERT_EQ(out.kind, Outcome::Kind::send_response);
    EXPECT_EQ(out.peer, p.to_ini);
    EXPECT_TRUE(p.rsp.scratch_wiped());
}

TEST(PipelineTest, Step1WrongLengthOrTypeIsDroppedFirst)
{
    Pair p;
    auto m = p.initiation(t0);
    std::vector<u8> longer(m.begin(), m.end());
    longer.push_back(0);
    EXPECT_EQ(p.rsp.on_initiation(longer, src, true, t0).reason, DropReason::malformed);
    m[1] = 1; // a reserved header byte
    EXPECT_EQ(p.rsp.on_initiation(m, src, true, t0).reason, DropReason::malformed);
    EXPECT_EQ(p.rsp.dh_operations(), 0U);
}

// Under load, a bad mac1 is dropped before any cookie work: no cookie reply,
// no randomness drawn (the cookie secret would be), no DH.
TEST(PipelineTest, UnderLoadMac1IsCheckedBeforeTheCookie)
{
    Pair p;
    auto m = p.initiation(t0);
    m[proto::layout::init_mac1] ^= 1U;
    usize const draws = p.rsp_rng.draws();
    auto const out = p.rsp.on_initiation(m, src, true, t0);
    EXPECT_EQ(out.kind, Outcome::Kind::drop);
    EXPECT_EQ(out.reason, DropReason::bad_mac1);
    EXPECT_EQ(p.rsp_rng.draws(), draws);
    EXPECT_EQ(p.rsp.dh_operations(), 0U);
}

// Under load, valid mac1 without a valid mac2 gets a cookie reply, before the
// rate limiter: any number of them leave the source's tokens untouched.
TEST(PipelineTest, UnderLoadTheCookieComesBeforeTheRateLimit)
{
    Pair p;
    auto const m = p.initiation(t0);
    p.rsp_rng.push(std::vector<u8>(32, 3)); // cookie secret R, drawn once
    for (int i = 0; i < 50; ++i) {
        p.rsp_rng.push(std::vector<u8>(24, 4)); // one nonce per reply
        auto const out = p.rsp.on_initiation(m, src, true, t0);
        ASSERT_EQ(out.kind, Outcome::Kind::send_cookie_reply) << i;
    }
    EXPECT_EQ(p.rsp.dh_operations(), 0U);

    // The initiator stores the cookie; its next initiations carry mac2 and
    // reach the rate limiter with a full bucket (burst 5).
    p.rsp_rng.push(std::vector<u8>(24, 4));
    auto const reply = p.rsp.on_initiation(p.initiation(t0), src, true, t0);
    ASSERT_EQ(reply.kind, Outcome::Kind::send_cookie_reply);
    ASSERT_EQ(p.ini.on_cookie_reply(reply.cookie_reply, t0).kind, Outcome::Kind::cookie_stored);
    for (int i = 0; i < 5; ++i) {
        p.expect_response();
        auto const out = p.rsp.on_initiation(p.initiation(t0), src, true,
                                             t0 + (static_cast<i64>(i) * 21 * ns_per_ms));
        EXPECT_EQ(out.kind, Outcome::Kind::send_response)
            << i << " reason " << static_cast<int>(out.reason);
    }
}

// Under load, the rate limit comes before any DH: once the bucket is empty,
// a valid initiation with a valid mac2 is dropped without computing one.
TEST(PipelineTest, TheRateLimitComesBeforeTheDh)
{
    Pair p;
    MonoTime now = t0;
    p.obtain_cookie(src, now);
    for (int i = 0; i < 5; ++i) {
        p.expect_response();
        now = now + (21 * ns_per_ms); // stays clear of the 20 ms flood rule
        ASSERT_EQ(p.rsp.on_initiation(p.initiation(now), src, true, now).kind,
                  Outcome::Kind::send_response)
            << i;
    }
    // 5 × 21 ms refilled only 2 tokens at 20/s; spend them, then the next is dropped.
    int accepted_more = 0;
    for (int i = 0; i < 3; ++i) {
        now = now + (21 * ns_per_ms);
        p.expect_response();
        auto const out = p.rsp.on_initiation(p.initiation(now), src, true, now);
        if (out.kind == Outcome::Kind::send_response) {
            ++accepted_more;
        } else {
            (void)p.rsp_rng.take_unused(); // the ephemeral was not drawn
        }
    }
    EXPECT_LT(accepted_more, 3);
    u64 const dh = p.rsp.dh_operations();
    auto const out = p.rsp.on_initiation(p.initiation(now), src, true, now);
    EXPECT_EQ(out.reason, DropReason::rate_limited);
    EXPECT_EQ(p.rsp.dh_operations(), dh) << "a rate-limited initiation must cost no DH";

    // Another source has its own bucket (the cookie is bound to the source).
    SourceAddress const other = SourceAddress::v4({198, 51, 100, 8}, 40000);
    now = now + (21 * ns_per_ms);
    p.obtain_cookie(other, now);
    p.expect_response();
    EXPECT_EQ(p.rsp.on_initiation(p.initiation(now), other, true, now).kind,
              Outcome::Kind::send_response);
}

// Decision 0014: not under load, the rate limit does not apply (as in
// WireGuard), so many initiations from one address (a NAT with many peers
// behind it) are all answered, and they leave the bucket untouched.
TEST(PipelineTest, NotUnderLoadTheRateLimitDoesNotApply)
{
    Pair p;
    MonoTime now = t0;
    for (int i = 0; i < 40; ++i) { // 40 in 840 ms; the limit would allow 5 + 16
        now = now + (21 * ns_per_ms);
        p.expect_response();
        ASSERT_EQ(p.rsp.on_initiation(p.initiation(now), src, false, now).kind,
                  Outcome::Kind::send_response)
            << i;
    }
    // Under load, the same source starts with a full bucket: burst 5, at the
    // same instant (the flood rule is per peer, so step past it each time).
    p.obtain_cookie(src, now);
    for (int i = 0; i < 5; ++i) {
        now = now + (21 * ns_per_ms);
        p.expect_response();
        EXPECT_EQ(p.rsp.on_initiation(p.initiation(now), src, true, now).kind,
                  Outcome::Kind::send_response)
            << i;
    }
}

// Under load, a message with a bad mac1 does not take a token.
TEST(PipelineTest, Mac1FailuresDoNotConsumeTokens)
{
    Pair p;
    p.obtain_cookie(src, t0);
    auto bad = p.initiation(t0);
    bad[proto::layout::init_mac1] ^= 1U;
    for (int i = 0; i < 100; ++i) {
        ASSERT_EQ(p.rsp.on_initiation(bad, src, true, t0).reason, DropReason::bad_mac1);
    }
    MonoTime now = t0;
    for (int i = 0; i < 5; ++i) {
        now = now + (21 * ns_per_ms);
        p.expect_response();
        EXPECT_EQ(p.rsp.on_initiation(p.initiation(now), src, true, now).kind,
                  Outcome::Kind::send_response)
            << i;
    }
}

// §3 step 8: a timestamp not newer than the greatest accepted is dropped.
TEST(PipelineTest, ReplayedOrOlderTimestampIsRejected)
{
    Pair p;
    p.expect_response();
    auto const first = p.initiation(t0);
    ASSERT_EQ(p.rsp.on_initiation(first, src, false, t0).kind, Outcome::Kind::send_response);

    // The same message again (equal timestamp): a replay.
    auto const replay = p.rsp.on_initiation(first, src, false, t0 + ns_per_s);
    EXPECT_EQ(replay.reason, DropReason::stale_timestamp);

    // A fresh message carrying an older timestamp, built at the Noise layer.
    auto const local = StaticIdentity::from_private(key_of(1));
    PeerKeys keys;
    ASSERT_TRUE(make_peer_keys(keys, local, p.rsp.public_key(), no_psk).has_value());
    InitiatorState st;
    Scratch scratch;
    std::array<u8, proto::initiation_size> old{};
    crypto::SecretKey32 const eph{key_of(5)};
    ASSERT_TRUE(create_initiation(old, st, local, keys, eph, 77,
                                  tai64n(WallTime{.unix_seconds = 1'700'000'000, .nanoseconds = 0}),
                                  scratch)
                    .has_value());
    CookieGenerator gen(p.rsp.public_key());
    gen.add_macs(old, t0);
    EXPECT_EQ(p.rsp.on_initiation(old, src, false, t0 + (2 * ns_per_s)).reason,
              DropReason::stale_timestamp);

    // A newer one is accepted.
    p.expect_response();
    EXPECT_EQ(p.rsp.on_initiation(p.initiation(t0), src, false, t0 + (3 * ns_per_s)).kind,
              Outcome::Kind::send_response);
}

// §3 step 9: at most one accepted initiation per peer per 20 ms.
TEST(PipelineTest, InitiationFloodIsDropped)
{
    Pair p;
    p.expect_response();
    ASSERT_EQ(p.rsp.on_initiation(p.initiation(t0), src, false, t0).kind,
              Outcome::Kind::send_response);
    auto const second = p.rsp.on_initiation(p.initiation(t0), src, false, t0 + (19 * ns_per_ms));
    EXPECT_EQ(second.reason, DropReason::flood);
    p.expect_response();
    EXPECT_EQ(p.rsp.on_initiation(p.initiation(t0), src, false, t0 + (20 * ns_per_ms)).kind,
              Outcome::Kind::send_response);
}

// §3 step 6: a static key that is not a configured peer.
TEST(PipelineTest, UnknownStaticKeyIsDropped)
{
    Pair p;
    SystemRandom rng;
    test::QueueIndices idx;
    HandshakeEngine stranger(StaticIdentity::from_private(key_of(3)), {}, rng, idx);
    auto const peer = stranger.add_peer(p.rsp.public_key(), no_psk).value();
    auto const m = stranger.create_initiation(peer, t0, p.wall).value();
    auto const out = p.rsp.on_initiation(m, src, false, t0);
    EXPECT_EQ(out.reason, DropReason::unknown_peer);
    EXPECT_TRUE(p.rsp.scratch_wiped());
}

// A forged message 2 must not cancel the pending handshake: the genuine
// response still completes it.
TEST(PipelineTest, ForgedResponseLeavesThePendingHandshake)
{
    Pair p;
    p.expect_response();
    auto const out = p.rsp.on_initiation(p.initiation(t0), src, false, t0);
    ASSERT_EQ(out.kind, Outcome::Kind::send_response);

    auto forged = out.response;
    forged[proto::layout::resp_encrypted_nothing] ^= 1U;
    // Recompute mac1 so the forgery reaches the cryptography.
    CookieGenerator gen(p.ini.public_key());
    gen.add_macs(forged, t0);
    auto const bad = p.ini.on_response(forged, src, false, t0);
    EXPECT_EQ(bad.reason, DropReason::decryption_failed);
    EXPECT_TRUE(p.ini.scratch_wiped());

    auto const good = p.ini.on_response(out.response, src, false, t0);
    EXPECT_EQ(good.kind, Outcome::Kind::session_established);

    // And a second copy of the genuine response finds nothing pending.
    EXPECT_EQ(p.ini.on_response(out.response, src, false, t0).reason, DropReason::unknown_index);
}

// The initiator applies mac1 and, under load, the cookie to message 2 (§3).
TEST(PipelineTest, ResponseUnderLoadAtTheInitiatorGetsACookieReply)
{
    Pair p;
    p.expect_response();
    auto const out = p.rsp.on_initiation(p.initiation(t0), src, false, t0);
    ASSERT_EQ(out.kind, Outcome::Kind::send_response);
    auto bad = out.response;
    bad[proto::layout::resp_mac1] ^= 1U;
    EXPECT_EQ(p.ini.on_response(bad, src, true, t0).reason, DropReason::bad_mac1);
    auto const cookie = p.ini.on_response(out.response, src, true, t0);
    EXPECT_EQ(cookie.kind, Outcome::Kind::send_cookie_reply);
}

} // namespace
} // namespace styx::session
