#include "styx/proto/messages.hpp"

#include "styx/core/types.hpp"
#include "styx/proto/constants.hpp"

#include <WireWrapper.h>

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
constexpr u16 ifla_qdisc = 6;
constexpr u16 ifla_txqlen = 13;
constexpr u16 ifla_stats64 = 23;
constexpr usize stats64_size = 64;
constexpr usize stats64_rx_dropped = 48;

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
        } else if (type == ifla_txqlen && v.size() >= 4) {
            out.txqlen = detail::load_u32_le(v, 0);
        } else if (type == ifla_qdisc) {
            out.qdisc = v;
        }
        off += (len + 3) & ~usize{3};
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
