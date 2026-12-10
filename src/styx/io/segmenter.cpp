#include "styx/io/segmenter.hpp"

#include "styx/core/types.hpp"
#include "styx/io/csum.hpp"
#include "styx/io/csum_impl.hpp"
#include "styx/io/headers.hpp"
#include "styx/io/short_copy.hpp"
#include "styx/proto/messages.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <expected>
#include <span>

namespace styx::io {
namespace {

// A computed UDP checksum of 0 is sent as 0xffff: 0 means "no checksum"
// (RFC 768) and is forbidden over IPv6 (RFC 8200 §8.1).
constexpr u16 udp_zero_checksum = udp_csum_zero;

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

// A 16-bit value as the checksum kernels would sum it from the packet:
// big-endian bytes, loaded in host order.
CsumPartial be16_word(u16 v) noexcept
{
    std::array<u8, 2> b{};
    store_be16(b, 0, v);
    return static_cast<CsumPartial>(detail::tail_word(b));
}

CsumPartial be32_words(u32 v) noexcept
{
    return csum_add(be16_word(static_cast<u16>(v >> 16U)), be16_word(static_cast<u16>(v)));
}

// The sum of a header of at most 60 bytes, inline.
CsumPartial header_sum(std::span<u8 const> hdr) noexcept
{
    return detail::fold64(detail::scalar_sum_from(hdr, 0, 0));
}

// What every segment of one segment() call shares, computed once per call
// (§1: hoist per batch, not per packet). Each base is the sum of a header
// with the fields that change per segment zeroed; a segment adds its own
// values for them as 16-bit words. One's-complement sums do not depend on
// where an aligned word sits, so this equals summing the rewritten header,
// and nothing is read back from the bytes just written (reading them back
// stalls on store forwarding: 4-byte loads over 1- and 2-byte stores).
struct GsoContext {
    CsumPartial pseudo_base = 0; // pseudo-header without its length
    CsumPartial ipv4_base = 0;   // IPv4 header without total length, ID, checksum
    CsumPartial l4_base = 0;     // TCP without sequence, offset+flags word, checksum;
                                 // UDP without length and checksum
    u16 ipv4_id0 = 0;
    u32 tcp_seq0 = 0;
    u8 tcp_offset_byte = 0; // data offset and reserved bits, next to the flags
};

GsoContext gso_context(std::span<u8 const> packet, InnerHeaders const& h) noexcept
{
    GsoContext cx;
    constexpr usize v4_addrs = 8;  // source and destination
    constexpr usize v6_addrs = 32; // source and destination
    std::array<u8, v6_addrs + 4> pseudo{};
    if (h.family == proto::IpFamily::v4) {
        std::ranges::copy(packet.subspan(off::ipv4_source, v4_addrs), pseudo.begin());
        pseudo.at(v4_addrs + 1) = h.l4;
        cx.pseudo_base = header_sum(std::span(pseudo).first(v4_addrs + 4));
        std::array<u8, 60> ip{}; // NOLINT(readability-magic-numbers): the largest IPv4 header
        std::ranges::copy(packet.first(h.ip_header_len), ip.begin());
        store_be16(ip, off::ipv4_total_length, 0);
        store_be16(ip, off::ipv4_id, 0);
        store_be16(ip, off::ipv4_checksum, 0);
        cx.ipv4_base = header_sum(std::span(ip).first(h.ip_header_len));
        cx.ipv4_id0 = load_be16(packet, off::ipv4_id);
    } else {
        std::ranges::copy(packet.subspan(off::ipv6_source, v6_addrs), pseudo.begin());
        pseudo.back() = h.l4;
        cx.pseudo_base = header_sum(pseudo);
    }
    std::array<u8, 60> l4{}; // NOLINT(readability-magic-numbers): the largest TCP header
    std::ranges::copy(packet.subspan(h.l4_offset(), h.l4_header_len), l4.begin());
    if (h.l4 == ip_proto::tcp) {
        cx.tcp_seq0 = load_be32(l4, off::tcp_sequence);
        cx.tcp_offset_byte = l4.at(off::tcp_flags - 1);
        store_be32(l4, off::tcp_sequence, 0);
        store_be16(l4, off::tcp_flags - 1, 0);
        store_be16(l4, off::tcp_checksum, 0);
    } else {
        store_be16(l4, off::udp_length, 0);
        store_be16(l4, off::udp_checksum, 0);
    }
    cx.l4_base = header_sum(std::span(l4).first(h.l4_header_len));
    return cx;
}

// One segment of a GSO super-packet: headers rewritten (§3.2), payload
// copied and summed in one pass, checksum written, padding zeroed. Header
// sums come from the context; the payload is the only call into `k`.
void write_gso_segment(CsumKernels const& k, VnetHdr const& vh, SuperPacket const& sp,
                       GsoContext const& cx, std::span<u8 const> packet, usize i, std::span<u8> dst,
                       usize inner_len) noexcept
{
    InnerHeaders const& h = sp.inner;
    usize const hdrs = h.payload_offset();
    usize const seg_payload = inner_len - hdrs;
    bool const last = i + 1 == sp.count;

    detail::short_copy(dst, packet.first(hdrs));
    auto const l4 = dst.subspan(h.l4_offset(), h.l4_header_len);
    if (h.family == proto::IpFamily::v4) {
        auto const total = static_cast<u16>(inner_len);
        auto const id = static_cast<u16>(cx.ipv4_id0 + static_cast<u16>(i));
        store_be16(dst, off::ipv4_total_length, total);
        store_be16(dst, off::ipv4_id, id);
        CsumPartial const ip = csum_add(cx.ipv4_base, csum_add(be16_word(total), be16_word(id)));
        store_csum(dst, off::ipv4_checksum, csum_fold(ip));
    } else {
        store_be16(dst, off::ipv6_payload_length, static_cast<u16>(inner_len - ipv6_header));
    }
    auto const l4_len = static_cast<u16>(h.l4_header_len + seg_payload);
    CsumPartial sum = csum_add(cx.pseudo_base, csum_add(cx.l4_base, be16_word(l4_len)));
    usize csum_at = 0;
    if (h.l4 == ip_proto::tcp) {
        u32 const seq = cx.tcp_seq0 + static_cast<u32>(i * vh.gso_size);
        store_be32(l4, off::tcp_sequence, seq);
        u8 flags = l4[off::tcp_flags];
        if (!last) {
            flags = static_cast<u8>(flags & ~(tcp_flag::fin | tcp_flag::psh));
        }
        if (i != 0) {
            flags = static_cast<u8>(flags & ~tcp_flag::cwr);
        }
        l4[off::tcp_flags] = flags;
        // The TCP length is in the pseudo-header only; the header has none.
        sum = csum_add(
            sum, csum_add(be32_words(seq),
                          be16_word(static_cast<u16>((u32{cx.tcp_offset_byte} << 8U) | flags))));
        csum_at = off::tcp_checksum;
    } else {
        // UDP carries its length twice: in the pseudo-header and here.
        store_be16(l4, off::udp_length, l4_len);
        sum = csum_add(sum, be16_word(l4_len));
        csum_at = off::udp_checksum;
    }
    sum = k.copy(dst.subspan(hdrs, seg_payload),
                 packet.subspan(hdrs + (i * vh.gso_size), seg_payload), sum);
    u16 folded = csum_fold(sum);
    if (h.l4 == ip_proto::udp && folded == 0) {
        folded = udp_zero_checksum;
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
        folded = udp_zero_checksum;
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
    GsoContext const cx =
        vh.gso_type != vnet::gso_none ? gso_context(packet, sp.inner) : GsoContext{};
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
            write_gso_segment(k, vh, sp, cx, packet, i, dst, inner_len);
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
