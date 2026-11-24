// Cookies and MACs (feature 1 §1.4, §2.4, §10.3: bound to source IP and port).
#include "styx/session/cookie.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/proto/constants.hpp"
#include "styx/proto/messages.hpp"
#include "styx/session/noise.hpp"

#include "test_support.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <vector>

namespace styx::session {
namespace {

// A message-shaped buffer: an initiation with arbitrary content.
std::array<u8, proto::initiation_size> message()
{
    std::array<u8, proto::initiation_size> m{};
    for (usize i = 0; i < m.size(); ++i) {
        m.at(i) = static_cast<u8>(i);
    }
    m.at(0) = 1;
    m.at(1) = m.at(2) = m.at(3) = 0;
    return m;
}

struct Sides {
    StaticIdentity responder = StaticIdentity::from_private(std::array<u8, 32>{7});
    CookieChecker checker{responder.public_key};
    CookieGenerator generator{responder.public_key};
    test::QueueRandom rng;
};

SourceAddress const src = SourceAddress::v4({10, 0, 0, 1}, 51820);

TEST(CookieTest, Mac1IsCheckedAndBoundToTheReceiversKey)
{
    Sides s;
    auto m = message();
    s.generator.add_macs(m, MonoTime{});
    EXPECT_TRUE(s.checker.check_mac1(m));
    m.at(10) ^= 1U;
    EXPECT_FALSE(s.checker.check_mac1(m));

    CookieChecker const other(StaticIdentity::from_private(std::array<u8, 32>{8}).public_key);
    m.at(10) ^= 1U;
    EXPECT_FALSE(other.check_mac1(m));
}

// The full cookie round trip, and the binding to address and port.
TEST(CookieTest, Mac2RoundTripBoundToIpAndPort)
{
    Sides s;
    MonoTime const now{ns_per_s};
    auto m = message();
    s.generator.add_macs(m, now);
    s.rng.push(std::vector<u8>(32, 3)); // R
    EXPECT_FALSE(s.checker.check_mac2(m, src, now, s.rng)) << "no cookie yet: mac2 is zero";

    s.rng.push(std::vector<u8>(24, 4)); // nonce
    std::array<u8, proto::cookie_reply_size> reply{};
    s.checker.create_reply(reply, m, src, now, s.rng);
    ASSERT_TRUE(s.generator.consume_reply(proto::CookieReplyView::parse(reply).value(), now));

    auto again = message();
    s.generator.add_macs(again, now);
    EXPECT_TRUE(s.checker.check_mac2(again, src, now, s.rng));
    EXPECT_FALSE(s.checker.check_mac2(again, SourceAddress::v4({10, 0, 0, 1}, 51821), now, s.rng));
    EXPECT_FALSE(s.checker.check_mac2(again, SourceAddress::v4({10, 0, 0, 2}, 51820), now, s.rng));
}

TEST(CookieTest, ReplyOnlyAuthenticatesForTheLastMessageSent)
{
    Sides s;
    MonoTime const now{ns_per_s};
    auto m = message();
    s.rng.push(std::vector<u8>(32, 3));
    s.rng.push(std::vector<u8>(24, 4));
    std::array<u8, proto::cookie_reply_size> reply{};
    s.generator.add_macs(m, now);
    s.checker.create_reply(reply, m, src, now, s.rng);

    auto other = message();
    other.at(50) ^= 1U;
    s.generator.add_macs(other, now); // a different message is now the last one sent
    EXPECT_FALSE(s.generator.consume_reply(proto::CookieReplyView::parse(reply).value(), now));

    CookieGenerator fresh(s.responder.public_key);
    EXPECT_FALSE(fresh.consume_reply(proto::CookieReplyView::parse(reply).value(), now))
        << "nothing was sent";
}

// §2.4: the initiator uses a cookie for 120 s minus 5 s.
TEST(CookieTest, InitiatorStopsUsingTheCookieAfter115Seconds)
{
    Sides s;
    MonoTime const now{ns_per_s};
    auto m = message();
    s.generator.add_macs(m, now);
    s.rng.push(std::vector<u8>(32, 3));
    s.rng.push(std::vector<u8>(24, 4));
    std::array<u8, proto::cookie_reply_size> reply{};
    s.checker.create_reply(reply, m, src, now, s.rng);
    ASSERT_TRUE(s.generator.consume_reply(proto::CookieReplyView::parse(reply).value(), now));

    auto late = message();
    s.generator.add_macs(late, now + (114 * ns_per_s));
    EXPECT_NE(late.at(proto::layout::init_mac2), 0) << "still used at 114 s";
    s.generator.add_macs(late, now + (115 * ns_per_s));
    EXPECT_TRUE(std::ranges::all_of(std::span{late}.last(16), [](u8 b) { return b == 0; }));
}

// §2.4: the secret R rotates every 120 s, so older cookies stop working.
TEST(CookieTest, SecretRotatesAfter120Seconds)
{
    Sides s;
    MonoTime const now{ns_per_s};
    auto m = message();
    s.generator.add_macs(m, now);
    s.rng.push(std::vector<u8>(32, 3));
    s.rng.push(std::vector<u8>(24, 4));
    std::array<u8, proto::cookie_reply_size> reply{};
    s.checker.create_reply(reply, m, src, now, s.rng);
    ASSERT_TRUE(s.generator.consume_reply(proto::CookieReplyView::parse(reply).value(), now));
    auto again = message();
    s.generator.add_macs(again, now);
    EXPECT_TRUE(s.checker.check_mac2(again, src, now + (119 * ns_per_s), s.rng));
    s.rng.push(std::vector<u8>(32, 5)); // a new R
    EXPECT_FALSE(s.checker.check_mac2(again, src, now + (120 * ns_per_s), s.rng));
    EXPECT_EQ(s.rng.pending(), 0U);
}

} // namespace
} // namespace styx::session
