#include "styx/proto/messages.hpp"

#include "styx/core/types.hpp"
#include "styx/proto/constants.hpp"

#include <WireWrapper.h>

#include <algorithm>
#include <expected>
#include <limits>
#include <optional>
#include <span>

namespace styx::proto {
namespace {

// The generated validators take a non-const pointer and a uint32_t length.
// They only read the buffer (that is part of what EverParse proves), so
// casting away const is sound. A datagram longer than 4 GiB cannot exist;
// treat one as invalid rather than truncating its length.
struct Input {
    u8* base;
    u32 len;
};

std::expected<Input, ParseError> input(std::span<u8 const> d) noexcept
{
    if (d.size() > std::numeric_limits<u32>::max() || d.empty()) {
        return std::unexpected(ParseError::invalid);
    }
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast): see above.
    return Input{.base = const_cast<u8*>(d.data()), .len = static_cast<u32>(d.size())};
}

// rtnetlink (linux/if_link.h): nlmsghdr + ifinfomsg, attribute types, and
// rx_dropped's offset in struct rtnl_link_stats64 (tx_dropped follows it).
constexpr usize link_reply_header = 32;
constexpr u16 rta_type_mask = 0x3fff; // without NLA_F_NESTED and NLA_F_NET_BYTEORDER
constexpr u16 ifla_mtu = 4;
constexpr u16 ifla_qdisc = 6;
constexpr u16 ifla_txqlen = 13;
constexpr u16 ifla_stats64 = 23;
constexpr usize stats64_size = 64;
constexpr usize stats64_rx_dropped = 48;
// linux/rtnetlink.h: nlmsghdr + rtmsg, RTA_OIF, RTA_METRICS, RTAX_MTU.
constexpr usize route_reply_header = 28;
constexpr u16 rta_oif = 4;
constexpr u16 rta_metrics = 8;
constexpr u16 rtax_mtu = 2;

// Calls f(type, value) for each attribute of a list a validator accepted.
template <class F>
void each_attr(std::span<u8 const> list, F const& f) noexcept
{
    usize off = 0;
    while (off < list.size()) {
        auto const len = static_cast<usize>(detail::load_le<2>(list, off));
        auto const type = static_cast<u16>(detail::load_le<2>(list, off + 2) & rta_type_mask);
        f(type, list.subspan(off + 4, len - 4));
        off += (len + 3) & ~usize{3};
    }
}

} // namespace

std::expected<MessageType, ParseError> classify(std::span<u8 const> datagram) noexcept
{
    auto in = input(datagram);
    // Not the Complete wrapper: only the header word is checked here; the
    // type's own validator checks the rest.
    if (!in || WireCheckHeader(in->base, in->len) == 0) {
        return std::unexpected(ParseError::invalid);
    }
    // The validator accepted the word, so it is 1..4.
    return static_cast<MessageType>(detail::load_u32_le(datagram, layout::header));
}

std::expected<InitiationView, ParseError> InitiationView::parse(std::span<u8 const> d) noexcept
{
    auto in = input(d);
    if (!in || WireCheckCompleteInitiation(in->base, in->len) == 0) {
        return std::unexpected(ParseError::invalid);
    }
    return InitiationView{d.first<initiation_size>()};
}

std::expected<ResponseView, ParseError> ResponseView::parse(std::span<u8 const> d) noexcept
{
    auto in = input(d);
    if (!in || WireCheckCompleteResponse(in->base, in->len) == 0) {
        return std::unexpected(ParseError::invalid);
    }
    return ResponseView{d.first<response_size>()};
}

std::expected<CookieReplyView, ParseError> CookieReplyView::parse(std::span<u8 const> d) noexcept
{
    auto in = input(d);
    if (!in || WireCheckCompleteCookieReply(in->base, in->len) == 0) {
        return std::unexpected(ParseError::invalid);
    }
    return CookieReplyView{d.first<cookie_reply_size>()};
}

std::expected<DataView, ParseError> DataView::parse(std::span<u8 const> d) noexcept
{
    auto in = input(d);
    if (!in || WireCheckCompleteData(in->len, in->base, in->len) == 0) {
        return std::unexpected(ParseError::invalid);
    }
    return DataView{d};
}

std::expected<InnerPacketView, ParseError>
InnerPacketView::parse(std::span<u8 const> plaintext) noexcept
{
    auto in = input(plaintext);
    if (!in) {
        return std::unexpected(ParseError::invalid);
    }
    auto be16 = [&](usize off) {
        return static_cast<usize>((usize{plaintext[off]} << 8U) | plaintext[off + 1]);
    };
    if (WireCheckCompleteInnerIpv4(in->len, in->base, in->len) != 0) {
        return InnerPacketView{plaintext, IpFamily::v4, be16(layout::ipv4_total_length)};
    }
    if (WireCheckCompleteInnerIpv6(in->len, in->base, in->len) != 0) {
        return InnerPacketView{plaintext, IpFamily::v6,
                               layout::ipv6_header_size + be16(layout::ipv6_payload_length)};
    }
    return std::unexpected(ParseError::invalid);
}

bool check_vnet_hdr(std::span<u8 const> bytes, u32 packet_len) noexcept
{
    auto in = input(bytes);
    return in && WireCheckCompleteVnetHdr(packet_len, in->base, in->len) != 0;
}

bool check_inner_ipv4_header(std::span<u8 const> packet) noexcept
{
    auto in = input(packet);
    return in && WireCheckCompleteInnerIpv4header(in->len, in->base, in->len) != 0;
}

bool check_inner_ipv6(std::span<u8 const> packet) noexcept
{
    auto in = input(packet);
    return in && WireCheckCompleteInnerIpv6(in->len, in->base, in->len) != 0;
}

bool check_inner_tcp(std::span<u8 const> segment) noexcept
{
    auto in = input(segment);
    return in && WireCheckCompleteInnerTcp(in->len, in->base, in->len) != 0;
}

bool check_inner_udp(std::span<u8 const> segment) noexcept
{
    auto in = input(segment);
    return in && WireCheckCompleteInnerUdp(in->len, in->base, in->len) != 0;
}

bool check_inner_ipv4_tcp_run(std::span<u8 const> packet, u8 vihl, u8 doff) noexcept
{
    auto in = input(packet);
    return in && WireCheckCompleteInnerIpv4tcpRun(vihl, doff, in->len, in->base, in->len) != 0;
}

bool check_inner_ipv6_tcp_run(std::span<u8 const> packet, u8 doff) noexcept
{
    auto in = input(packet);
    return in && WireCheckCompleteInnerIpv6tcpRun(doff, in->len, in->base, in->len) != 0;
}

std::optional<LinkInfo> parse_link_reply(std::span<u8 const> reply) noexcept
{
    auto in = input(reply);
    if (!in || WireCheckCompleteLinkReply(in->len, in->base, in->len) == 0) {
        return std::nullopt;
    }
    // The validator proved the attributes tile the rest; walk them.
    LinkInfo out;
    usize off = link_reply_header;
    while (off < reply.size()) {
        auto const len = static_cast<usize>(detail::load_le<2>(reply, off));
        u64 const type = detail::load_le<2>(reply, off + 2) & rta_type_mask;
        std::span<u8 const> const v = reply.subspan(off + 4, len - 4);
        if (type == ifla_stats64 && v.size() >= stats64_size) {
            out.rx_dropped = detail::load_u64_le(v, stats64_rx_dropped);
            out.tx_dropped = detail::load_u64_le(v, stats64_rx_dropped + 8);
        } else if (type == ifla_mtu && v.size() >= 4) {
            out.mtu = detail::load_u32_le(v, 0);
        } else if (type == ifla_txqlen && v.size() >= 4) {
            out.txqlen = detail::load_u32_le(v, 0);
        } else if (type == ifla_qdisc) {
            out.qdisc = v;
        }
        off += (len + 3) & ~usize{3};
    }
    return out;
}

std::optional<CtlMessage> parse_ctl(std::span<u8 const> plaintext) noexcept
{
    auto in = input(plaintext);
    if (!in || WireCheckCompleteCtlMessage(in->len, in->base, in->len) == 0) {
        return std::nullopt;
    }
    return CtlMessage{.kind = static_cast<CtlKind>(plaintext[1]),
                      .size = static_cast<u16>(detail::load_le<2>(plaintext, 2)),
                      .token = detail::load_u64_le(plaintext, 8)};
}

usize write_ctl(std::span<u8> out, CtlMessage const& m) noexcept
{
    usize const n = m.kind == CtlKind::probe ? m.size : ctl_header_size;
    if (n < ctl_header_size || out.size() < n) {
        return 0;
    }
    std::ranges::fill(out.first(n), u8{0});
    out[0] = ctl_marker;
    out[1] = static_cast<u8>(m.kind);
    out[2] = static_cast<u8>(m.size);
    out[3] = static_cast<u8>(m.size >> 8U);
    for (usize i = 0; i < 8; ++i) {
        out[8 + i] = static_cast<u8>(m.token >> (8U * i));
    }
    return n;
}

bool check_inner_icmp_head(std::span<u8 const> icmp) noexcept
{
    auto in = input(icmp);
    return in && WireCheckCompleteInnerIcmpHead(in->len, in->base, in->len) != 0;
}

std::optional<RouteInfo> parse_route_reply(std::span<u8 const> reply) noexcept
{
    auto in = input(reply);
    if (!in || WireCheckCompleteRouteReply(in->len, in->base, in->len) == 0) {
        return std::nullopt;
    }
    RouteInfo out;
    bool ok = true;
    each_attr(reply.subspan(route_reply_header), [&](u16 type, std::span<u8 const> v) {
        if (type == rta_oif && v.size() >= 4) {
            out.oif = detail::load_u32_le(v, 0);
        } else if (type == rta_metrics) {
            auto m = input(v);
            if (v.empty()) {
                return;
            }
            if (!m || WireCheckCompleteRtAttrList(m->len, m->base, m->len) == 0) {
                ok = false;
                return;
            }
            each_attr(v, [&](u16 t, std::span<u8 const> mv) {
                if (t == rtax_mtu && mv.size() >= 4) {
                    out.mtu = detail::load_u32_le(mv, 0);
                }
            });
        }
    });
    if (!ok) {
        return std::nullopt;
    }
    return out;
}

} // namespace styx::proto

// Called by the generated wrappers (WireWrapper.c) with a static type name,
// field name and reason when validation fails. Deliberately empty: a bad
// datagram is a normal drop, not an error to log (docs/ENGINEERING.md), and nothing
// about packet contents may be logged. Counting drops belongs to
// observability (feature 10).
extern "C" void WireEverParseError(char const* /*struct_name*/, char const* /*field_name*/,
                                   char const* /*reason*/)
{
}
