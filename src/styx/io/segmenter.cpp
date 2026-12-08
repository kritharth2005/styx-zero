#include "styx/io/segmenter.hpp"

#include "styx/core/types.hpp"
#include "styx/io/csum.hpp"
#include "styx/io/headers.hpp"
#include "styx/proto/messages.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <expected>
#include <span>

namespace styx::io {
namespace {

constexpr usize v4_addrs = 8;  // source and destination
constexpr usize v6_addrs = 32; // source and destination

// The pseudo-header sum (RFC 793/768 for IPv4, RFC 8200 §8.1 for IPv6) of
// a transport segment of `l4_len` bytes, in the representation csum.hpp
// uses: the bytes laid out as on the wire, summed by the kernel.
CsumPartial pseudo_header(CsumKernels const& k, std::span<u8 const> ip, proto::IpFamily f,
                          u8 protocol, usize l4_len) noexcept
{
    if (f == proto::IpFamily::v4) {
        std::array<u8, v4_addrs + 4> b{};
        std::ranges::copy(ip.subspan(off::ipv4_source, v4_addrs), b.begin());
        b[v4_addrs + 1] = protocol;
        store_be16(b, v4_addrs + 2, static_cast<u16>(l4_len));
        return k.partial(b, 0);
    }
    std::array<u8, v6_addrs + 8> b{};
    std::ranges::copy(ip.subspan(off::ipv6_source, v6_addrs), b.begin());
    store_be32(b, v6_addrs, static_cast<u32>(l4_len));
    b[v6_addrs + 7] = protocol;
    return k.partial(b, 0);
}

void store_csum(std::span<u8> b, usize at, u16 folded) noexcept
{
    std::memcpy(b.subspan(at, sizeof folded).data(), &folded, sizeof folded);
}

bool gso_matches(VnetHdr const& vh, InnerHeaders const& h) noexcept
{
    switch (vh.gso_type) {
    case vnet::gso_tcpv4:
        return h.family == proto::IpFamily::v4 && h.l4 == ip_proto::tcp;
    case vnet::gso_tcpv6:
        return h.family == proto::IpFamily::v6 && h.l4 == ip_proto::tcp;
    case vnet::gso_udp_l4:
        return h.l4 == ip_proto::udp;
    default:
        return false;
    }
}

// One segment of a GSO super-packet: headers rewritten (§3.2), payload
// copied and summed in one pass, checksum written, padding zeroed.
void write_gso_segment(CsumKernels const& k, VnetHdr const& vh, SuperPacket const& sp,
                       std::span<u8 const> packet, usize i, std::span<u8> dst,
                       usize inner_len) noexcept
{
    InnerHeaders const& h = sp.inner;
    usize const hdrs = h.payload_offset();
    usize const seg_payload = inner_len - hdrs;
    bool const last = i + 1 == sp.count;

    std::memcpy(dst.data(), packet.data(), hdrs);
    auto const l4 = dst.subspan(h.l4_offset(), h.l4_header_len);
    if (h.family == proto::IpFamily::v4) {
        store_be16(dst, off::ipv4_total_length, static_cast<u16>(inner_len));
        store_be16(dst, off::ipv4_id,
                   static_cast<u16>(load_be16(packet, off::ipv4_id) + static_cast<u16>(i)));
        store_be16(dst, off::ipv4_checksum, 0);
        store_csum(dst, off::ipv4_checksum,
                   csum_fold(k.partial(dst.first(h.ip_header_len), 0)));
    } else {
        store_be16(dst, off::ipv6_payload_length, static_cast<u16>(inner_len - ipv6_header));
    }
    usize csum_at = 0;
    if (h.l4 == ip_proto::tcp) {
        u32 const seq0 = load_be32(packet, h.l4_offset() + off::tcp_sequence);
        store_be32(l4, off::tcp_sequence, seq0 + static_cast<u32>(i * vh.gso_size));
        u8 flags = l4[off::tcp_flags];
        if (!last) {
            flags = static_cast<u8>(flags & ~(tcp_flag::fin | tcp_flag::psh));
        }
        if (i != 0) {
            flags = static_cast<u8>(flags & ~tcp_flag::cwr);
        }
        l4[off::tcp_flags] = flags;
        csum_at = off::tcp_checksum;
    } else {
        store_be16(l4, off::udp_length, static_cast<u16>(udp_header + seg_payload));
        csum_at = off::udp_checksum;
    }
    store_be16(l4, csum_at, 0);

    CsumPartial sum = pseudo_header(k, dst, h.family, h.l4, h.l4_header_len + seg_payload);
    sum = k.partial(l4, sum);
    sum = k.copy(dst.subspan(hdrs, seg_payload),
                 packet.subspan(hdrs + (i * vh.gso_size), seg_payload), sum);
    u16 folded = csum_fold(sum);
    if (h.l4 == ip_proto::udp && folded == 0) {
        folded = 0xFFFF; // 0 means "no checksum" (RFC 768; forbidden over IPv6)
    }
    store_csum(l4, csum_at, folded);
}

// A single packet (gso NONE): copied as is; a partial checksum (§2.1,
// NEEDS_CSUM) is finished in the same pass.
void write_single(CsumKernels const& k, VnetHdr const& vh, std::span<u8 const> packet,
                  std::span<u8> dst) noexcept
{
    if ((vh.flags & vnet::needs_csum) == 0) {
        std::memcpy(dst.data(), packet.data(), packet.size());
        return;
    }
    std::memcpy(dst.data(), packet.data(), vh.csum_start);
    // The checksum field holds the pseudo-header sum; summing over it
    // finishes the checksum.
    CsumPartial const sum = k.copy(dst.subspan(vh.csum_start, packet.size() - vh.csum_start),
                                   packet.subspan(vh.csum_start), 0);
    u16 folded = csum_fold(sum);
    if (vh.csum_offset == vnet::csum_offset_udp && folded == 0) {
        folded = 0xFFFF;
    }
    store_csum(dst, usize{vh.csum_start} + vh.csum_offset, folded);
}

} // namespace

std::expected<SuperPacket, SegmentError> plan_segments(VnetHdr const& vh,
                                                       std::span<u8 const> packet) noexcept
{
    SuperPacket sp;
    if (vh.gso_type == vnet::gso_none) {
        sp.count = 1;
        return sp;
    }
    auto const h = parse_inner(packet);
    if (!h || h->l4 == 0) {
        return std::unexpected(SegmentError::not_segmentable);
    }
    u16 const want_offset = h->l4 == ip_proto::tcp ? vnet::csum_offset_tcp : vnet::csum_offset_udp;
    if (!gso_matches(vh, *h) || vh.csum_start != h->ip_header_len ||
        vh.csum_offset != want_offset || h->payload_len() == 0) {
        return std::unexpected(SegmentError::bad_header);
    }
    sp.inner = *h;
    sp.count = (h->payload_len() + vh.gso_size - 1) / vh.gso_size;
    return sp;
}

std::expected<usize, SegmentError> segment(CsumKernels const& k, VnetHdr const& vh,
                                           SuperPacket const& sp, std::span<u8 const> packet,
                                           SegmentLayout const& layout, usize first,
                                           std::span<u8> out, std::span<Segment> segs) noexcept
{
    usize written = 0;
    usize cursor = 0;
    for (usize i = first; i < sp.count && written < segs.size(); ++i) {
        usize inner_len = packet.size();
        if (vh.gso_type != vnet::gso_none) {
            usize const done = i * vh.gso_size;
            usize const seg_payload = std::min<usize>(vh.gso_size, sp.inner.payload_len() - done);
            inner_len = sp.inner.payload_offset() + seg_payload;
        }
        usize const padded = padded_length(inner_len, layout.mtu);
        usize const need = layout.head_room + padded + layout.tail_room;
        if (out.size() - cursor < need) {
            break;
        }
        auto const dst = out.subspan(cursor + layout.head_room, padded);
        if (vh.gso_type == vnet::gso_none) {
            write_single(k, vh, packet, dst);
        } else {
            write_gso_segment(k, vh, sp, packet, i, dst, inner_len);
        }
        std::fill(dst.begin() + static_cast<std::ptrdiff_t>(inner_len), dst.end(), u8{0});
        segs[written] = Segment{.offset = cursor, .inner_len = inner_len, .padded_len = padded};
        cursor += need;
        ++written;
    }
    if (written == 0 && first < sp.count && !segs.empty()) {
        return std::unexpected(SegmentError::out_too_small);
    }
    return written;
}

} // namespace styx::io
