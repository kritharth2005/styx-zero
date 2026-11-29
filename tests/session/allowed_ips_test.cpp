// §6.1 step 12: allowed-IP prefixes (configuration text) and their match.
#include "styx/session/allowed_ips.hpp"

#include "styx/core/types.hpp"
#include "styx/proto/messages.hpp"

#include <gtest/gtest.h>

#include <array>
#include <string_view>
#include <vector>

namespace styx::session {
namespace {

using proto::IpFamily;

// The parsed prefix; fails the test if the text does not parse.
IpPrefix prefix(std::string_view text)
{
    auto p = IpPrefix::parse(text);
    if (!p) {
        ADD_FAILURE() << "bad prefix " << text;
        return {};
    }
    return *p;
}

TEST(AllowedIpsTest, ParsesPrefixesAndClearsHostBits)
{
    auto const p = prefix("10.1.2.3/16");
    EXPECT_EQ(p.family, IpFamily::v4);
    EXPECT_EQ(p.bits, 16);
    EXPECT_EQ(p.address[0], 10);
    EXPECT_EQ(p.address[1], 1);
    EXPECT_EQ(p.address[2], 0) << "host bits cleared";
    auto const q = prefix("fd00::1/64");
    EXPECT_EQ(q.family, IpFamily::v6);
    EXPECT_EQ(q.address[15], 0);
}

TEST(AllowedIpsTest, RejectsMalformedText)
{
    for (auto const* t : {"10.0.0.0", "10.0.0.0/33", "::/129", "10.0.0.0/-1", "10.0.0.0/8x",
                          "nonsense/8", "/8", "10.0.0.0/"}) {
        EXPECT_FALSE(IpPrefix::parse(t).has_value()) << t;
    }
}

TEST(AllowedIpsTest, MatchesOnPrefixBitsAndFamily)
{
    AllowedIps a;
    std::vector<IpPrefix> const ps{prefix("10.0.0.0/23"), prefix("fd00:1::/32")};
    a.assign(ps);
    std::array<u8, 4> in{10, 0, 1, 255};
    std::array<u8, 4> out{10, 0, 2, 0};
    EXPECT_TRUE(a.contains(IpFamily::v4, in));
    EXPECT_FALSE(a.contains(IpFamily::v4, out));
    std::array<u8, 16> v6{0xfd, 0x00, 0x00, 0x01, 0xff};
    EXPECT_TRUE(a.contains(IpFamily::v6, v6));
    v6[3] = 2;
    EXPECT_FALSE(a.contains(IpFamily::v6, v6));
    // Same leading bytes, other family.
    std::array<u8, 16> v4_as_v6{10, 0, 1, 1};
    EXPECT_FALSE(a.contains(IpFamily::v6, v4_as_v6));
}

TEST(AllowedIpsTest, ZeroLengthPrefixMatchesTheWholeFamilyOnly)
{
    AllowedIps a;
    std::vector<IpPrefix> const ps{prefix("0.0.0.0/0")};
    a.assign(ps);
    std::array<u8, 4> any{203, 0, 113, 9};
    std::array<u8, 16> v6{};
    EXPECT_TRUE(a.contains(IpFamily::v4, any));
    EXPECT_FALSE(a.contains(IpFamily::v6, v6));
}

TEST(AllowedIpsTest, EmptyListAllowsNothing)
{
    AllowedIps const a;
    std::array<u8, 4> any{10, 0, 0, 1};
    EXPECT_FALSE(a.contains(IpFamily::v4, any));
}

} // namespace
} // namespace styx::session
