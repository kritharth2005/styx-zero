#pragma once

// Feature 4 §2.1 and §7: the virtio-net header and the inner IP, TCP and
// UDP headers the segmenter and the coalescer read. Every parse goes
// through a generated validator (invariant 7) and returns offsets and
// field values; nothing casts a buffer to a struct.

#include "styx/core/types.hpp"
#include "styx/io/csum.hpp"
#include "styx/proto/messages.hpp"

#include <optional>
#include <span>

namespace styx::io {

// §2.1, values as the virtio specification numbers them.
namespace vnet {
inline constexpr usize size = 10;
inline constexpr u8 needs_csum = 1;
inline constexpr u8 data_valid = 2;
inline constexpr u8 gso_none = 0;
inline constexpr u8 gso_tcpv4 = 1;
inline constexpr u8 gso_tcpv6 = 4;
inline constexpr u8 gso_udp_l4 = 5;
inline constexpr u16 csum_offset_tcp = 16;
inline constexpr u16 csum_offset_udp = 6;
} // namespace vnet

struct VnetHdr {
    u8 flags = 0;
    u8 gso_type = vnet::gso_none;
    u16 hdr_len = 0; // a hint on read, never trusted
    u16 gso_size = 0;
    u16 csum_start = 0;
    u16 csum_offset = 0;
};

// Parses the 10 bytes in front of a packet of `packet_len` bytes. Empty if
// the header breaks §2.1 (counted as vnet_bad by the caller).
[[nodiscard]] std::optional<VnetHdr> parse_vnet_hdr(std::span<u8 const, vnet::size> bytes,
                                                    usize packet_len) noexcept;

// Writes `h` little-endian (the engine sets TUNSETVNETLE).
void write_vnet_hdr(std::span<u8, vnet::size> out, VnetHdr const& h) noexcept;

namespace ip_proto {
inline constexpr u8 tcp = 6;
inline constexpr u8 udp = 17;
} // namespace ip_proto

namespace tcp_flag {
inline constexpr u8 fin = 0x01;
inline constexpr u8 syn = 0x02;
inline constexpr u8 rst = 0x04;
inline constexpr u8 psh = 0x08;
inline constexpr u8 ack = 0x10;
inline constexpr u8 urg = 0x20;
inline constexpr u8 ece = 0x40;
inline constexpr u8 cwr = 0x80;
} // namespace tcp_flag

// Byte offsets inside the headers, for reading and rewriting fields.
namespace off {
inline constexpr usize ipv4_tos = 1;
inline constexpr usize ipv4_total_length = 2;
inline constexpr usize ipv4_id = 4;
inline constexpr usize ipv4_flags_fragment = 6;
inline constexpr usize ipv4_ttl = 8;
inline constexpr usize ipv4_protocol = 9;
inline constexpr usize ipv4_checksum = 10;
inline constexpr usize ipv4_source = 12;
inline constexpr usize ipv6_payload_length = 4;
inline constexpr usize ipv6_next_header = 6;
inline constexpr usize ipv6_hop_limit = 7;
inline constexpr usize ipv6_source = 8;
inline constexpr usize tcp_sequence = 4;
inline constexpr usize tcp_acknowledgement = 8;
inline constexpr usize tcp_flags = 13;
inline constexpr usize tcp_checksum = 16;
inline constexpr usize udp_length = 4;
inline constexpr usize udp_checksum = 6;
} // namespace off

inline constexpr usize ipv4_min_header = 20;
inline constexpr usize ipv6_header = 40;
inline constexpr usize tcp_min_header = 20;
inline constexpr usize udp_header = 8;
// RFC 768: a computed UDP checksum of 0 is sent as all ones (0 means none).
inline constexpr u16 udp_csum_zero = 0xFFFF;
inline constexpr usize max_ip_len = 65535; // the IPv4 total length field's maximum

// What the parser found in an inner packet. `l4` is tcp or udp only when
// its header validated, the packet is not an IPv4 fragment, and (IPv6) the
// transport header follows the fixed header directly; otherwise `l4` is 0
// and the packet is still a valid IP packet that the coalescer passes
// through on its own and the segmenter refuses.
struct InnerHeaders {
    proto::IpFamily family = proto::IpFamily::v4;
    u8 ip_header_len = 0; // 20 to 60 (IPv4), 40 (IPv6)
    u8 l4 = 0;            // ip_proto::tcp, ip_proto::udp or 0
    u8 l4_header_len = 0; // TCP 20 to 60, UDP 8
    u16 total_len = 0;    // the IP packet's own length, at most the bytes given
    bool fragment = false;

    [[nodiscard]] usize l4_offset() const noexcept { return ip_header_len; }
    [[nodiscard]] usize payload_offset() const noexcept
    {
        return usize{ip_header_len} + l4_header_len;
    }
    [[nodiscard]] usize payload_len() const noexcept { return total_len - payload_offset(); }
};

// The pseudo-header sum (RFC 9293 §3.1 and RFC 768 for IPv4, RFC 8200
// §8.1 for IPv6) of a transport segment of `l4_len` bytes, taking the
// addresses from the IP header in `ip` and the protocol from `h`.
[[nodiscard]] CsumPartial pseudo_header_sum(CsumKernels const& k, std::span<u8 const> ip,
                                            InnerHeaders const& h, usize l4_len) noexcept;

// Parses an inner IP packet (bytes may run past its end, e.g. padding).
// Empty if the IP header does not validate.
[[nodiscard]] std::optional<InnerHeaders> parse_inner(std::span<u8 const> packet) noexcept;

// Big-endian field access, bounds-checked by span.
[[nodiscard]] inline u16 load_be16(std::span<u8 const> b, usize at) noexcept
{
    return static_cast<u16>((u32{b[at]} << 8U) | b[at + 1]);
}
[[nodiscard]] inline u32 load_be32(std::span<u8 const> b, usize at) noexcept
{
    return (u32{load_be16(b, at)} << 16U) | load_be16(b, at + 2);
}
inline void store_be16(std::span<u8> b, usize at, u16 v) noexcept
{
    b[at] = static_cast<u8>(v >> 8U);
    b[at + 1] = static_cast<u8>(v); // the low byte
}
inline void store_be32(std::span<u8> b, usize at, u32 v) noexcept
{
    store_be16(b, at, static_cast<u16>(v >> 16U));
    store_be16(b, at + 2, static_cast<u16>(v)); // the low half
}

} // namespace styx::io
