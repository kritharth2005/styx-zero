#pragma once

// Read-only views over messages that the generated EverParse validators
// (Wire.3d) have accepted (invariant 7). parse() validates; the accessors
// then read fields at fixed offsets with explicit little-endian loads, never
// by casting the buffer to a struct (docs/ENGINEERING.md, Integers).
//
// A view borrows the buffer: it must outlive the view and stay unchanged.
// Rejection is a normal result: the caller drops the datagram.

#include "styx/core/types.hpp"
#include "styx/proto/constants.hpp"

#include <expected>
#include <optional>
#include <span>

namespace styx::proto {

enum class ParseError : u8 {
    invalid, // wrong length, header word or layout
};

// Field offsets and sizes from §1.2 to §1.5.
namespace layout {

inline constexpr usize header = 0;
inline constexpr usize key_size = 32;
inline constexpr usize mac_size = 16;

// §1.2 initiation
inline constexpr usize init_sender_index = 4;
inline constexpr usize init_ephemeral = 8;
inline constexpr usize init_encrypted_static = 40;
inline constexpr usize encrypted_static_size = 48;
inline constexpr usize init_encrypted_timestamp = 88;
inline constexpr usize encrypted_timestamp_size = 28;
inline constexpr usize init_mac1 = 116;
inline constexpr usize init_mac2 = 132;

// §1.3 response
inline constexpr usize resp_sender_index = 4;
inline constexpr usize resp_receiver_index = 8;
inline constexpr usize resp_ephemeral = 12;
inline constexpr usize resp_encrypted_nothing = 44;
inline constexpr usize encrypted_nothing_size = 16;
inline constexpr usize resp_mac1 = 60;
inline constexpr usize resp_mac2 = 76;

// §1.4 cookie reply
inline constexpr usize cookie_receiver_index = 4;
inline constexpr usize cookie_nonce = 8;
inline constexpr usize cookie_nonce_size = 24;
inline constexpr usize cookie_encrypted_cookie = 32;
inline constexpr usize encrypted_cookie_size = 32;

// §1.5 data
inline constexpr usize data_receiver_index = 4;
inline constexpr usize data_counter = 8;

static_assert(init_mac2 + mac_size == initiation_size);
static_assert(resp_mac2 + mac_size == response_size);
static_assert(cookie_encrypted_cookie + encrypted_cookie_size == cookie_reply_size);
static_assert(data_counter + sizeof(u64) == data_header_size);

} // namespace layout

namespace detail {

template <usize N>
[[nodiscard]] constexpr u64 load_le(std::span<u8 const> b, usize off) noexcept
{
    u64 v = 0;
    for (usize i = 0; i < N; ++i) {
        v |= static_cast<u64>(b[off + i]) << (8U * i);
    }
    return v;
}

[[nodiscard]] constexpr u32 load_u32_le(std::span<u8 const> b, usize off) noexcept
{
    return static_cast<u32>(load_le<4>(b, off));
}

[[nodiscard]] constexpr u64 load_u64_le(std::span<u8 const> b, usize off) noexcept
{
    return load_le<8>(b, off);
}

} // namespace detail

// §1.1 / §6.1 step 1: route a datagram by its header word alone.
[[nodiscard]] std::expected<MessageType, ParseError>
classify(std::span<u8 const> datagram) noexcept;

class InitiationView {
public:
    [[nodiscard]] static std::expected<InitiationView, ParseError>
    parse(std::span<u8 const> datagram) noexcept;

    using Key = std::span<u8 const, layout::key_size>;
    using Mac = std::span<u8 const, layout::mac_size>;

    [[nodiscard]] std::span<u8 const, initiation_size> bytes() const noexcept { return b_; }
    [[nodiscard]] u32 sender_index() const noexcept
    {
        return detail::load_u32_le(b_, layout::init_sender_index);
    }
    [[nodiscard]] Key unencrypted_ephemeral() const noexcept
    {
        return b_.subspan<layout::init_ephemeral, layout::key_size>();
    }
    [[nodiscard]] std::span<u8 const, layout::encrypted_static_size>
    encrypted_static() const noexcept
    {
        return b_.subspan<layout::init_encrypted_static, layout::encrypted_static_size>();
    }
    [[nodiscard]] std::span<u8 const, layout::encrypted_timestamp_size>
    encrypted_timestamp() const noexcept
    {
        return b_.subspan<layout::init_encrypted_timestamp, layout::encrypted_timestamp_size>();
    }
    [[nodiscard]] Mac mac1() const noexcept
    {
        return b_.subspan<layout::init_mac1, layout::mac_size>();
    }
    [[nodiscard]] Mac mac2() const noexcept
    {
        return b_.subspan<layout::init_mac2, layout::mac_size>();
    }

private:
    explicit InitiationView(std::span<u8 const, initiation_size> b) noexcept
        : b_(b)
    {
    }
    std::span<u8 const, initiation_size> b_;
};

class ResponseView {
public:
    [[nodiscard]] static std::expected<ResponseView, ParseError>
    parse(std::span<u8 const> datagram) noexcept;

    using Key = std::span<u8 const, layout::key_size>;
    using Mac = std::span<u8 const, layout::mac_size>;

    [[nodiscard]] std::span<u8 const, response_size> bytes() const noexcept { return b_; }
    [[nodiscard]] u32 sender_index() const noexcept
    {
        return detail::load_u32_le(b_, layout::resp_sender_index);
    }
    [[nodiscard]] u32 receiver_index() const noexcept
    {
        return detail::load_u32_le(b_, layout::resp_receiver_index);
    }
    [[nodiscard]] Key unencrypted_ephemeral() const noexcept
    {
        return b_.subspan<layout::resp_ephemeral, layout::key_size>();
    }
    [[nodiscard]] std::span<u8 const, layout::encrypted_nothing_size>
    encrypted_nothing() const noexcept
    {
        return b_.subspan<layout::resp_encrypted_nothing, layout::encrypted_nothing_size>();
    }
    [[nodiscard]] Mac mac1() const noexcept
    {
        return b_.subspan<layout::resp_mac1, layout::mac_size>();
    }
    [[nodiscard]] Mac mac2() const noexcept
    {
        return b_.subspan<layout::resp_mac2, layout::mac_size>();
    }

private:
    explicit ResponseView(std::span<u8 const, response_size> b) noexcept
        : b_(b)
    {
    }
    std::span<u8 const, response_size> b_;
};

class CookieReplyView {
public:
    [[nodiscard]] static std::expected<CookieReplyView, ParseError>
    parse(std::span<u8 const> datagram) noexcept;

    [[nodiscard]] std::span<u8 const, cookie_reply_size> bytes() const noexcept { return b_; }
    [[nodiscard]] u32 receiver_index() const noexcept
    {
        return detail::load_u32_le(b_, layout::cookie_receiver_index);
    }
    [[nodiscard]] std::span<u8 const, layout::cookie_nonce_size> nonce() const noexcept
    {
        return b_.subspan<layout::cookie_nonce, layout::cookie_nonce_size>();
    }
    [[nodiscard]] std::span<u8 const, layout::encrypted_cookie_size>
    encrypted_cookie() const noexcept
    {
        return b_.subspan<layout::cookie_encrypted_cookie, layout::encrypted_cookie_size>();
    }

private:
    explicit CookieReplyView(std::span<u8 const, cookie_reply_size> b) noexcept
        : b_(b)
    {
    }
    std::span<u8 const, cookie_reply_size> b_;
};

class DataView {
public:
    [[nodiscard]] static std::expected<DataView, ParseError>
    parse(std::span<u8 const> datagram) noexcept;

    [[nodiscard]] std::span<u8 const> bytes() const noexcept { return b_; }
    [[nodiscard]] u32 receiver_index() const noexcept
    {
        return detail::load_u32_le(b_, layout::data_receiver_index);
    }
    [[nodiscard]] u64 counter() const noexcept
    {
        return detail::load_u64_le(b_, layout::data_counter);
    }
    // Encrypted payload followed by its 16-byte tag; at least 16 bytes.
    [[nodiscard]] std::span<u8 const> ciphertext() const noexcept
    {
        return b_.subspan(data_header_size);
    }

private:
    explicit DataView(std::span<u8 const> b) noexcept
        : b_(b)
    {
    }
    std::span<u8 const> b_;
};

// §1.5 and §6.1 step 12: the inner IP packet in a non-empty decrypted
// plaintext, followed by zero padding. Validated by InnerIpv4 or InnerIpv6
// (Wire.3d): the version, and that the IP header's own length fits in the
// plaintext. Fields are big-endian (network order).
enum class IpFamily : u8 { v4 = 4, v6 = 6 };

namespace layout {
inline constexpr usize ipv4_header_size = 20;
inline constexpr usize ipv4_total_length = 2;
inline constexpr usize ipv4_source = 12;
inline constexpr usize ipv4_destination = 16;
inline constexpr usize ipv6_header_size = 40;
inline constexpr usize ipv6_payload_length = 4;
inline constexpr usize ipv6_source = 8;
inline constexpr usize ipv6_destination = 24;
} // namespace layout

class InnerPacketView {
public:
    [[nodiscard]] static std::expected<InnerPacketView, ParseError>
    parse(std::span<u8 const> plaintext) noexcept;

    [[nodiscard]] IpFamily family() const noexcept { return family_; }
    // The packet without its padding: the length its IP header declares.
    [[nodiscard]] std::span<u8 const> packet() const noexcept { return b_.first(length_); }
    // 4 bytes for IPv4, 16 for IPv6.
    [[nodiscard]] std::span<u8 const> source() const noexcept
    {
        return family_ == IpFamily::v4 ? b_.subspan(layout::ipv4_source, 4)
                                       : b_.subspan(layout::ipv6_source, 16);
    }
    // 4 bytes for IPv4, 16 for IPv6 (feature 2: the send path's allowed-IPs
    // lookup of a packet read from the TUN device).
    [[nodiscard]] std::span<u8 const> destination() const noexcept
    {
        return family_ == IpFamily::v4 ? b_.subspan(layout::ipv4_destination, 4)
                                       : b_.subspan(layout::ipv6_destination, 16);
    }

private:
    InnerPacketView(std::span<u8 const> b, IpFamily f, usize length) noexcept
        : b_(b)
        , family_(f)
        , length_(length)
    {
    }
    std::span<u8 const> b_;
    IpFamily family_;
    usize length_;
};

// Feature 4 §7: generated validators for the headers the segmenter and
// coalescer read; true iff `bytes` is exactly one valid instance.
[[nodiscard]] bool check_vnet_hdr(std::span<u8 const> bytes, u32 packet_len) noexcept;
[[nodiscard]] bool check_inner_ipv4_header(std::span<u8 const> packet) noexcept;
[[nodiscard]] bool check_inner_ipv6(std::span<u8 const> packet) noexcept;
[[nodiscard]] bool check_inner_tcp(std::span<u8 const> segment) noexcept;
[[nodiscard]] bool check_inner_udp(std::span<u8 const> segment) noexcept;
// Feature 5 M1b: a later packet of a TCP run, given the first packet's
// version/IHL and data-offset bytes (decision 0057).
[[nodiscard]] bool check_inner_ipv4_tcp_run(std::span<u8 const> packet, u8 vihl, u8 doff) noexcept;
[[nodiscard]] bool check_inner_ipv6_tcp_run(std::span<u8 const> packet, u8 doff) noexcept;

// Feature 4 §8.3 and A6: what the engine reads from an RTM_NEWLINK reply.
struct LinkInfo {
    u64 rx_dropped = 0;
    u64 tx_dropped = 0;
    u32 txqlen = 0;
    u32 mtu = 0;               // Feature 6: IFLA_MTU
    std::span<u8 const> qdisc; // NUL-terminated name in the reply; empty if absent
};
[[nodiscard]] std::optional<LinkInfo> parse_link_reply(std::span<u8 const> reply) noexcept;

// Feature 6 §5: a message between Styx peers, carried as a data plaintext.
enum class CtlKind : u8 { hello = 1, probe = 2, ack = 3 };
inline constexpr u8 ctl_marker = 0xF1;
inline constexpr usize ctl_header_size = 16;
struct CtlMessage {
    CtlKind kind = CtlKind::hello;
    u16 size = 0;
    u64 token = 0;
};
// The whole plaintext, through CtlMessage (Wire.3d); nullopt if invalid.
[[nodiscard]] std::optional<CtlMessage> parse_ctl(std::span<u8 const> plaintext) noexcept;
// Writes `m` into out[0, n): n is 16, or m.size for a probe (zero padded).
// Returns n, or 0 if `out` is too small.
[[nodiscard]] usize write_ctl(std::span<u8> out, CtlMessage const& m) noexcept;

// Feature 6 §4.1: an inner ICMP or ICMPv6 message's first 4 bytes, by
// InnerIcmpHead. `icmp` is everything after the IP header.
[[nodiscard]] bool check_inner_icmp_head(std::span<u8 const> icmp) noexcept;

// Decision 0067: the output interface and the route's MTU metric (0 if
// none) from an RTM_NEWROUTE reply.
struct RouteInfo {
    u32 oif = 0;
    u32 mtu = 0;
};
[[nodiscard]] std::optional<RouteInfo> parse_route_reply(std::span<u8 const> reply) noexcept;

} // namespace styx::proto
