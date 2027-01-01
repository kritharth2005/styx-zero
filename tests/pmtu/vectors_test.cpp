// Feature 6 §9: §5 messages and PTB against tools/pmtu-model/gen_vectors.py,
// and the route reply parser of decision 0067.

#include "../io/must.hpp"
#include "styx/core/types.hpp"
#include "styx/io/csum.hpp"
#include "styx/io/ptb.hpp"
#include "styx/proto/messages.hpp"

#include <pmtu_vectors.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <span>
#include <string_view>
#include <vector>

namespace styx {
namespace {

namespace v = styx::vectors::pmtu;

std::vector<u8> hex(std::string_view s)
{
    auto nibble = [](char c) {
        return static_cast<u8>(c <= '9' ? c - '0' : c - 'a' + 10);
    };
    std::vector<u8> out(s.size() / 2);
    for (usize i = 0; i < out.size(); ++i) {
        out[i] = static_cast<u8>((nibble(s[2 * i]) << 4U) | nibble(s[(2 * i) + 1]));
    }
    return out;
}

TEST(PmtuVectors, ValidMessagesParseAndRoundTrip)
{
    for (auto const& c : v::ctl_valid) {
        std::vector<u8> const b = hex(c.bytes);
        auto const m = io::test::must(proto::parse_ctl(b), "a valid message");
        EXPECT_EQ(static_cast<unsigned>(m.kind), c.kind) << c.name;
        EXPECT_EQ(m.size, c.size) << c.name;
        EXPECT_EQ(m.token, c.token) << c.name;
        std::vector<u8> out(2000, 0xAA);
        usize const n = proto::write_ctl(out, m);
        ASSERT_EQ(n, b.size()) << c.name;
        EXPECT_EQ(std::vector<u8>(out.begin(), out.begin() + static_cast<long>(n)), b) << c.name;
    }
}

TEST(PmtuVectors, InvalidMessagesAreRejected)
{
    for (auto const& c : v::ctl_invalid) {
        EXPECT_FALSE(proto::parse_ctl(hex(c.bytes))) << c.name;
    }
}

TEST(PmtuVectors, WriteRefusesASmallBuffer)
{
    std::array<u8, 39> out{};
    EXPECT_EQ(proto::write_ctl(out, {.kind = proto::CtlKind::probe, .size = 40, .token = 1}), 0U);
    EXPECT_EQ(proto::write_ctl(out, {.kind = proto::CtlKind::probe, .size = 8, .token = 1}), 0U);
}

TEST(PmtuVectors, PacketTooBigMatchesTheModel)
{
    for (auto const& c : v::ptb) {
        std::vector<u8> out(1500, 0xAA);
        usize const n = io::build_ptb(hex(c.packet), static_cast<u16>(c.e), out);
        out.resize(n);
        EXPECT_EQ(out, hex(c.ptb)) << c.name;
        if (n != 0) {
            // A valid checksum sums to zero over the IPv4 header.
            usize const ihl = (out[0] >> 4U) == 4 ? 20 : 0;
            if (ihl != 0) {
                EXPECT_EQ(io::csum_fold(io::csum_scalar().partial(std::span(out).first(20), 0)), 0)
                    << c.name;
            }
        }
    }
}

TEST(PmtuVectors, PacketTooBigNeedsRoom)
{
    std::vector<u8> const pkt = hex(v::ptb[0].packet);
    std::array<u8, 100> out{};
    EXPECT_EQ(io::build_ptb(pkt, 1380, out), 0U);
}

// nlmsghdr(16) + rtmsg(12) + RTA_OIF(8) + RTA_METRICS(4 + RTAX_MTU 8).
std::vector<u8> route_reply(bool with_mtu, bool bad_nested = false)
{
    std::vector<u8> b(28, 0);
    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters): offset, value, width
    auto put = [&](usize off, u32 v, usize n) {
        for (usize i = 0; i < n; ++i) {
            b[off + i] = static_cast<u8>(v >> (8U * i));
        }
    };
    auto attr = [&](u16 type, std::vector<u8> const& value) {
        usize const off = b.size();
        b.resize(off + 4 + value.size());
        put(off, static_cast<u32>(4 + value.size()), 2);
        put(off + 2, type, 2);
        std::ranges::copy(value, b.begin() + static_cast<long>(off) + 4);
        b.resize((b.size() + 3) & ~usize{3});
    };
    put(4, 24, 2); // RTM_NEWROUTE
    attr(4, {7, 0, 0, 0});
    if (with_mtu) {
        std::vector<u8> m{8, 0, 2, 0, 0x78, 0x05, 0, 0}; // RTAX_MTU 1400
        if (bad_nested) {
            m[0] = 12; // longer than the list
        }
        attr(8, m);
    }
    put(0, static_cast<u32>(b.size()), 4);
    return b;
}

TEST(PmtuRoute, ReadsTheOutputInterfaceAndTheMtuMetric)
{
    auto const r = io::test::must(proto::parse_route_reply(route_reply(true)));
    EXPECT_EQ(r.oif, 7U);
    EXPECT_EQ(r.mtu, 1400U);
    auto const n = io::test::must(proto::parse_route_reply(route_reply(false)));
    EXPECT_EQ(n.mtu, 0U);
}

TEST(PmtuRoute, RejectsBadReplies)
{
    EXPECT_FALSE(proto::parse_route_reply(route_reply(true, true)));
    std::vector<u8> b = route_reply(true);
    b[4] = 16; // RTM_NEWLINK
    EXPECT_FALSE(proto::parse_route_reply(b));
    b = route_reply(true);
    b.pop_back();
    EXPECT_FALSE(proto::parse_route_reply(b));
}

} // namespace
} // namespace styx
