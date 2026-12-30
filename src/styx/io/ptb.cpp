#include "styx/io/ptb.hpp"

#include "styx/core/types.hpp"
#include "styx/io/csum.hpp"
#include "styx/io/headers.hpp"
#include "styx/proto/messages.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <span>

namespace styx::io {
namespace {

constexpr u8 proto_icmp = 1;
constexpr u8 proto_fragment = 44;
constexpr u8 proto_icmpv6 = 58;
constexpr usize icmp_header = 8;
constexpr usize icmp_checksum = 2;
constexpr usize icmp_mtu_v4 = 6; // after 2 unused bytes
constexpr usize icmp_mtu_v6 = 4;
constexpr usize ipv4_destination = 16;
constexpr usize ipv6_destination = 24;
constexpr usize ipv4_addr = 4;
constexpr usize ipv6_addr = 16;
constexpr u8 ipv4_version_ihl5 = 0x45;
constexpr u8 ipv6_version = 0x60;
constexpr u8 tos_internetwork_control = 0xC0; // as Linux sends ICMP errors
constexpr u8 hop_limit = 64;
constexpr u8 icmp_unreachable = 3;
constexpr u8 icmp_frag_needed = 4;
constexpr u8 icmpv6_too_big = 2;
constexpr u8 icmpv6_first_info = 128; // ICMPv6 types below are errors
constexpr u16 fragment_offset_mask = 0x1FFF;
constexpr u16 min_ipv6_mtu = 1280;
constexpr u8 octet_max = 0xFF;
constexpr u8 class_d_mask = 0xF0;
constexpr u8 ihl_mask = 0x0F;
constexpr u8 class_d = 0xE0;
constexpr std::array<u8, 5> icmpv4_errors{3, 4, 5, 11, 12}; // RFC 792, 1112, 1191

u16 be16(std::span<u8 const> b, usize at) noexcept
{
    return static_cast<u16>((u16{b[at]} << 8U) | b[at + 1]);
}
void put16(std::span<u8> b, usize at, u16 v) noexcept
{
    b[at] = static_cast<u8>(v >> 8U);
    b[at + 1] = static_cast<u8>(v & octet_max);
}
// Folds `s` and stores it as the kernels compute it (host order, csum.hpp).
void put_csum(std::span<u8> field, CsumPartial s) noexcept
{
    u16 const c = csum_fold(s);
    std::memcpy(field.data(), &c, sizeof c);
}
CsumPartial sum(std::span<u8 const> b, CsumPartial seed = 0) noexcept
{
    return csum_scalar().partial(b, seed);
}

bool v4_unusable(std::span<u8 const> a) noexcept
{
    bool const any = std::ranges::all_of(a, [](u8 x) { return x == 0; });
    bool const bcast = std::ranges::all_of(a, [](u8 x) { return x == octet_max; });
    return any || bcast || (a[0] & class_d_mask) == class_d;
}
bool v6_unusable(std::span<u8 const> a) noexcept
{
    return a[0] == octet_max || std::ranges::all_of(a, [](u8 x) { return x == 0; });
}

usize ptb_v4(std::span<u8 const> pkt, u16 e, std::span<u8> out) noexcept
{
    if (!proto::check_inner_ipv4_header(pkt)) {
        return 0;
    }
    usize const ihl = static_cast<usize>(pkt[0] & ihl_mask) * 4;
    usize const total = be16(pkt, off::ipv4_total_length);
    if ((be16(pkt, off::ipv4_flags_fragment) & fragment_offset_mask) != 0) {
        return 0;
    }
    std::span<u8 const> const src = pkt.subspan(off::ipv4_source, ipv4_addr);
    std::span<u8 const> const dst = pkt.subspan(ipv4_destination, ipv4_addr);
    if (v4_unusable(src) || v4_unusable(dst)) {
        return 0;
    }
    if (pkt[off::ipv4_protocol] == proto_icmp) {
        std::span<u8 const> const icmp = pkt.subspan(ihl, total - ihl);
        if (!proto::check_inner_icmp_head(icmp) || std::ranges::contains(icmpv4_errors, icmp[0])) {
            return 0;
        }
    }
    usize const quote = std::min(total, ptb_max_v4 - ipv4_min_header - icmp_header);
    usize const n = ipv4_min_header + icmp_header + quote;
    if (out.size() < n) {
        return 0;
    }
    std::ranges::fill(out.first(ipv4_min_header + icmp_header), u8{0});
    out[0] = ipv4_version_ihl5;
    out[off::ipv4_tos] = tos_internetwork_control;
    put16(out, off::ipv4_total_length, static_cast<u16>(n));
    out[off::ipv4_ttl] = hop_limit;
    out[off::ipv4_protocol] = proto_icmp;
    std::ranges::copy(dst, out.begin() + off::ipv4_source); // from the address it was for
    std::ranges::copy(src, out.begin() + ipv4_destination);
    put_csum(out.subspan(off::ipv4_checksum), sum(out.first(ipv4_min_header)));
    std::span<u8> const icmp = out.subspan(ipv4_min_header, icmp_header + quote);
    icmp[0] = icmp_unreachable;
    icmp[1] = icmp_frag_needed;
    put16(icmp, icmp_mtu_v4, e);
    std::ranges::copy(pkt.first(quote), icmp.begin() + icmp_header);
    put_csum(icmp.subspan(icmp_checksum), sum(icmp));
    return n;
}

usize ptb_v6(std::span<u8 const> pkt, u16 e, std::span<u8> out) noexcept
{
    if (pkt.size() < ipv6_header || !proto::check_inner_ipv6(pkt)) {
        return 0;
    }
    usize const total = ipv6_header + usize{be16(pkt, off::ipv6_payload_length)};
    std::span<u8 const> const src = pkt.subspan(off::ipv6_source, ipv6_addr);
    std::span<u8 const> const dst = pkt.subspan(ipv6_destination, ipv6_addr);
    u8 const next = pkt[off::ipv6_next_header];
    if (v6_unusable(src) || v6_unusable(dst) || next == proto_fragment) {
        return 0;
    }
    if (next == proto_icmpv6) {
        std::span<u8 const> const icmp = pkt.subspan(ipv6_header, total - ipv6_header);
        if (!proto::check_inner_icmp_head(icmp) || icmp[0] < icmpv6_first_info) {
            return 0;
        }
    }
    usize const quote = std::min(total, ptb_max_v6 - ipv6_header - icmp_header);
    usize const n = ipv6_header + icmp_header + quote;
    if (out.size() < n) {
        return 0;
    }
    std::ranges::fill(out.first(ipv6_header + icmp_header), u8{0});
    out[0] = ipv6_version;
    put16(out, off::ipv6_payload_length, static_cast<u16>(icmp_header + quote));
    out[off::ipv6_next_header] = proto_icmpv6;
    out[off::ipv6_hop_limit] = hop_limit;
    std::ranges::copy(dst, out.begin() + off::ipv6_source);
    std::ranges::copy(src, out.begin() + ipv6_destination);
    std::span<u8> const icmp = out.subspan(ipv6_header, icmp_header + quote);
    icmp[0] = icmpv6_too_big;
    u32 const mtu = std::max(e, min_ipv6_mtu);
    put16(icmp, icmp_mtu_v6, static_cast<u16>(mtu >> 16U));
    put16(icmp, icmp_mtu_v6 + 2, static_cast<u16>(mtu));
    std::ranges::copy(pkt.first(quote), icmp.begin() + icmp_header);
    // The pseudo-header: both addresses, the upper-layer length, next header.
    std::array<u8, 8> tail{};
    put16(tail, 2, static_cast<u16>(icmp.size()));
    tail.back() = proto_icmpv6;
    CsumPartial const s = sum(tail, sum(out.subspan(off::ipv6_source, 2 * ipv6_addr)));
    put_csum(icmp.subspan(icmp_checksum), sum(icmp, s));
    return n;
}

} // namespace

usize build_ptb(std::span<u8 const> pkt, u16 e, std::span<u8> out) noexcept
{
    if (pkt.empty()) {
        return 0;
    }
    switch (static_cast<proto::IpFamily>(pkt[0] >> 4U)) {
    case proto::IpFamily::v4:
        return ptb_v4(pkt, e, out);
    case proto::IpFamily::v6:
        return ptb_v6(pkt, e, out);
    }
    return 0;
}

} // namespace styx::io
