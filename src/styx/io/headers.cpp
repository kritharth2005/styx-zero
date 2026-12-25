#include "styx/io/headers.hpp"

#include "styx/core/types.hpp"
#include "styx/io/csum.hpp"
#include "styx/proto/messages.hpp"

#include <algorithm>
#include <array>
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
    b[at] = static_cast<u8>(v); // the low byte
    b[at + 1] = static_cast<u8>(v >> 8U);
}

constexpr u16 ipv4_fragment_bits = 0x3FFF; // MF and the fragment offset
constexpr usize tcp_data_offset = 12;      // byte: data offset in the high nibble
// vnet header field offsets (little-endian 16-bit fields after flags and gso_type)
constexpr usize vnet_hdr_len = 2;
constexpr usize vnet_gso_size = 4;
constexpr usize vnet_csum_start = 6;
constexpr usize vnet_csum_offset = 8;
constexpr u8 ihl_mask = 0x0F;
constexpr unsigned ip_version_4 = 4;
constexpr unsigned ip_version_6 = 6;

// Validates the transport header of `segment` (the bytes from it to the
// end of the IP packet) and records it in `h`.
void parse_l4(InnerHeaders& h, u8 protocol, std::span<u8 const> segment) noexcept
{
    if (protocol == ip_proto::tcp) {
        if (proto::check_inner_tcp(segment)) {
            h.l4 = ip_proto::tcp;
            h.l4_header_len = static_cast<u8>((segment[tcp_data_offset] >> 4U) * 4U);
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
                   .hdr_len = load_le16(s, vnet_hdr_len),
                   .gso_size = load_le16(s, vnet_gso_size),
                   .csum_start = load_le16(s, vnet_csum_start),
                   .csum_offset = load_le16(s, vnet_csum_offset)};
}

void write_vnet_hdr(std::span<u8, vnet::size> out, VnetHdr const& h) noexcept
{
    auto const s = std::span<u8>(out);
    s[0] = h.flags;
    s[1] = h.gso_type;
    store_le16(s, vnet_hdr_len, h.hdr_len);
    store_le16(s, vnet_gso_size, h.gso_size);
    store_le16(s, vnet_csum_start, h.csum_start);
    store_le16(s, vnet_csum_offset, h.csum_offset);
}

CsumPartial pseudo_header_sum(CsumKernels const& k, std::span<u8 const> ip, InnerHeaders const& h,
                              usize l4_len) noexcept
{
    constexpr usize v4_addrs = 8;  // source and destination
    constexpr usize v6_addrs = 32; // source and destination
    if (h.family == proto::IpFamily::v4) {
        // addresses, zero, protocol, 16-bit length
        std::array<u8, v4_addrs + 4> b{};
        std::ranges::copy(ip.subspan(off::ipv4_source, v4_addrs), b.begin());
        b.at(v4_addrs + 1) = h.l4;
        store_be16(b, v4_addrs + 2, static_cast<u16>(l4_len));
        return k.partial(b, 0);
    }
    // addresses, 32-bit length, three zeros, next header
    std::array<u8, v6_addrs + 8> b{};
    std::ranges::copy(ip.subspan(off::ipv6_source, v6_addrs), b.begin());
    store_be32(b, v6_addrs, static_cast<u32>(l4_len));
    b.back() = h.l4;
    return k.partial(b, 0);
}

std::optional<InnerHeaders> parse_inner(std::span<u8 const> packet) noexcept
{
    if (packet.empty() || packet.size() > std::numeric_limits<u16>::max()) {
        return std::nullopt;
    }
    InnerHeaders h;
    if ((packet[0] >> 4U) == ip_version_4) {
        if (!proto::check_inner_ipv4_header(packet)) {
            return std::nullopt;
        }
        h.family = proto::IpFamily::v4;
        h.ip_header_len = static_cast<u8>((packet[0] & ihl_mask) * 4U);
        h.total_len = load_be16(packet, off::ipv4_total_length);
        h.fragment = (load_be16(packet, off::ipv4_flags_fragment) & ipv4_fragment_bits) != 0;
        if (!h.fragment) {
            parse_l4(h, packet[off::ipv4_protocol],
                     packet.subspan(h.ip_header_len, h.total_len - h.ip_header_len));
        }
        return h;
    }
    if ((packet[0] >> 4U) == ip_version_6) {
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

InnerRun run_of(std::span<u8 const> packet, InnerHeaders const& h) noexcept
{
    InnerRun r;
    if (h.l4 != ip_proto::tcp || h.fragment || h.total_len != packet.size()) {
        return r;
    }
    r.first = h;
    r.vihl = h.family == proto::IpFamily::v4 ? packet[0] : u8{0};
    r.doff = packet[h.l4_offset() + tcp_data_offset];
    return r;
}

std::optional<InnerHeaders> parse_in_run(std::span<u8 const> packet, InnerRun const& run) noexcept
{
    if (run.doff == 0) {
        return std::nullopt;
    }
    bool const ok = run.first.family == proto::IpFamily::v4
                        ? proto::check_inner_ipv4_tcp_run(packet, run.vihl, run.doff)
                        : proto::check_inner_ipv6_tcp_run(packet, run.doff);
    if (!ok) {
        return std::nullopt;
    }
    InnerHeaders h = run.first;
    h.total_len = static_cast<u16>(packet.size());
    return h;
}

} // namespace styx::io
