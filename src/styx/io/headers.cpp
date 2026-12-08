#include "styx/io/headers.hpp"

#include "styx/core/types.hpp"
#include "styx/proto/messages.hpp"

#include <limits>
#include <optional>
#include <span>

namespace styx::io {
namespace {

u16 load_le16(std::span<u8 const> b, usize at) noexcept
{
    return static_cast<u16>(u32{b[at]} | (u32{b[at + 1]} << 8U));
}

void store_le16(std::span<u8> b, usize at, u16 v) noexcept
{
    b[at] = static_cast<u8>(v & 0xFFU);
    b[at + 1] = static_cast<u8>(v >> 8U);
}

constexpr u16 ipv4_fragment_bits = 0x3FFF; // MF and the fragment offset

// Validates the transport header of `segment` (the bytes from it to the
// end of the IP packet) and records it in `h`.
void parse_l4(InnerHeaders& h, u8 protocol, std::span<u8 const> segment) noexcept
{
    if (protocol == ip_proto::tcp) {
        if (proto::check_inner_tcp(segment)) {
            h.l4 = ip_proto::tcp;
            h.l4_header_len = static_cast<u8>((segment[12] >> 4U) * 4U);
        }
    } else if (protocol == ip_proto::udp) {
        if (proto::check_inner_udp(segment)) {
            h.l4 = ip_proto::udp;
            h.l4_header_len = static_cast<u8>(udp_header);
        }
    }
}

} // namespace

std::optional<VnetHdr> parse_vnet_hdr(std::span<u8 const, vnet::size> bytes,
                                      usize packet_len) noexcept
{
    if (packet_len > std::numeric_limits<u32>::max()) {
        return std::nullopt;
    }
    auto const s = std::span<u8 const>(bytes);
    if (!proto::check_vnet_hdr(s, static_cast<u32>(packet_len))) {
        return std::nullopt;
    }
    return VnetHdr{.flags = s[0],
                   .gso_type = s[1],
                   .hdr_len = load_le16(s, 2),
                   .gso_size = load_le16(s, 4),
                   .csum_start = load_le16(s, 6),
                   .csum_offset = load_le16(s, 8)};
}

void write_vnet_hdr(std::span<u8, vnet::size> out, VnetHdr const& h) noexcept
{
    auto const s = std::span<u8>(out);
    s[0] = h.flags;
    s[1] = h.gso_type;
    store_le16(s, 2, h.hdr_len);
    store_le16(s, 4, h.gso_size);
    store_le16(s, 6, h.csum_start);
    store_le16(s, 8, h.csum_offset);
}

std::optional<InnerHeaders> parse_inner(std::span<u8 const> packet) noexcept
{
    if (packet.empty() || packet.size() > std::numeric_limits<u16>::max()) {
        return std::nullopt;
    }
    InnerHeaders h;
    if ((packet[0] >> 4U) == 4U) {
        if (!proto::check_inner_ipv4_header(packet)) {
            return std::nullopt;
        }
        h.family = proto::IpFamily::v4;
        h.ip_header_len = static_cast<u8>((packet[0] & 0x0FU) * 4U);
        h.total_len = load_be16(packet, off::ipv4_total_length);
        h.fragment = (load_be16(packet, off::ipv4_flags_fragment) & ipv4_fragment_bits) != 0;
        if (!h.fragment) {
            parse_l4(h, packet[off::ipv4_protocol],
                     packet.subspan(h.ip_header_len, h.total_len - h.ip_header_len));
        }
        return h;
    }
    if ((packet[0] >> 4U) == 6U) {
        if (!proto::check_inner_ipv6(packet)) {
            return std::nullopt;
        }
        h.family = proto::IpFamily::v6;
        h.ip_header_len = static_cast<u8>(ipv6_header);
        h.total_len = static_cast<u16>(ipv6_header + load_be16(packet, off::ipv6_payload_length));
        // Extension headers are not followed: such a packet has l4 = 0.
        parse_l4(h, packet[off::ipv6_next_header],
                 packet.subspan(ipv6_header, h.total_len - ipv6_header));
        return h;
    }
    return std::nullopt;
}

} // namespace styx::io
