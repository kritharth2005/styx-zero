#include "styx/core/types.hpp"
#include "styx/os/rtnl.hpp"
#include "styx/proto/messages.hpp"

#include <gtest/gtest.h>

#include <array>
#include <fstream>
#include <string_view>

namespace styx::os {
namespace {

// Feature 4 §8.3: the kernel's reply for lo passes the generated validator
// and gives the same txqueuelen as sysfs.
TEST(RtnlTest, LoopbackLinkReplyParses)
{
    auto const fd = open_rtnl();
    ASSERT_TRUE(fd.has_value());
    u32 const lo = interface_index("lo");
    ASSERT_NE(lo, 0U);
    std::array<u8, 16384> buf{};
    auto const reply = get_link(fd->get(), lo, buf);
    ASSERT_TRUE(reply.has_value()) << reply.error().call;
    auto const parsed = proto::parse_link_reply(*reply);
    ASSERT_TRUE(parsed.has_value());
    auto const info = parsed.value_or(proto::LinkInfo{});
    u32 sysfs = 0;
    std::ifstream("/sys/class/net/lo/tx_queue_len") >> sysfs;
    EXPECT_EQ(info.txqlen, sysfs);
    EXPECT_FALSE(info.qdisc.empty());
    // A length that disagrees with nlmsg_len is refused.
    EXPECT_FALSE(proto::parse_link_reply(reply->first(reply->size() - 1)).has_value());
}

TEST(RtnlTest, UnknownInterfaceHasNoIndex)
{
    EXPECT_EQ(interface_index("styx-none-xyz"), 0U);
}

} // namespace
} // namespace styx::os
