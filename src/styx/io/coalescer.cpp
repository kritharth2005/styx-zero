#include "styx/io/coalescer.hpp"

#include "styx/core/types.hpp"
#include "styx/io/csum.hpp"
#include "styx/io/headers.hpp"
#include "styx/proto/messages.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <span>

namespace styx::io {
namespace {

constexpr u8 ipv4_flags_mask = 0xE0; // reserved, DF, MF
// Multiply-xor hashing a word at a time: the key is 40 bytes, and a
// byte-at-a-time hash (FNV) cost about 100 cycles per packet offered.
constexpr u64 mix_mul = 0x9E37'79B9'7F4A'7C15ULL; // 2^64 / golden ratio
constexpr unsigned mix_shift = 32;

u64 mix(u64 h, u64 w) noexcept
{
    return (h ^ w) * mix_mul;
}

// The checksum field of a packet the kernel will finish (CHECKSUM_PARTIAL):
// the pseudo-header sum, folded, not complemented.
u16 partial_pseudo(std::span<u8 const> ip, InnerHeaders const& h, usize l4_len) noexcept
{
    return static_cast<u16>(~csum_fold(pseudo_header_sum(csum_scalar(), ip, h, l4_len)));
}

// Whether two runs of whole 32-bit words (TCP options) are equal.
bool same_words(std::span<u8 const> a, std::span<u8 const> b) noexcept
{
    u32 diff = 0;
    for (usize i = 0; i + 4 <= a.size(); i += 4) {
        u32 x = 0;
        u32 y = 0;
        std::memcpy(&x, a.subspan(i, 4).data(), 4);
        std::memcpy(&y, b.subspan(i, 4).data(), 4);
        diff |= x ^ y;
    }
    return diff == 0;
}

u8 gso_type_of(InnerHeaders const& h) noexcept
{
    if (h.l4 == ip_proto::udp) {
        return vnet::gso_udp_l4;
    }
    return h.family == proto::IpFamily::v4 ? vnet::gso_tcpv4 : vnet::gso_tcpv6;
}

} // namespace

Coalescer::Coalescer(CoalescerConfig const& cfg) noexcept
    : cfg_(cfg)
{
    cfg_.max_segments = std::min(cfg_.max_segments, segment_cap);
}

Coalescer::FlowKey Coalescer::key_of(std::span<u8 const> p, InnerHeaders const& h) noexcept
{
    FlowKey k;
    k.family = static_cast<u8>(h.family);
    k.l4 = h.l4;
    if (h.family == proto::IpFamily::v4) {
        std::ranges::copy(p.subspan(off::ipv4_source, 8), k.addrs.begin());
    } else {
        std::ranges::copy(p.subspan(off::ipv6_source, 32), k.addrs.begin());
    }
    k.ports = load_be32(p, h.l4_offset());
    return k;
}

[[gnu::always_inline]] inline bool Coalescer::candidate(std::span<u8 const> p,
                                                        InnerHeaders const& h) const noexcept
{
    if (h.payload_len() == 0) {
        return false;
    }
    if (h.family == proto::IpFamily::v4 && h.ip_header_len != ipv4_min_header) {
        return false; // IPv4 options
    }
    if (h.l4 == ip_proto::tcp) {
        u8 const f = p[h.l4_offset() + off::tcp_flags];
        return f == tcp_flag::ack || f == (tcp_flag::ack | tcp_flag::psh);
    }
    if (h.l4 == ip_proto::udp && cfg_.udp) {
        return load_be16(p, h.l4_offset() + off::udp_length) == h.total_len - h.ip_header_len;
    }
    return false;
}

[[gnu::always_inline]] inline bool Coalescer::can_merge(Entry const& e, std::span<u8 const> p,
                                                        InnerHeaders const& h) const noexcept
{
    usize const pl = h.payload_len();
    if (e.closed || e.count >= cfg_.max_segments || e.ip_len + pl > cfg_.max_bytes ||
        pl > e.gso_size) {
        return false;
    }
    std::span<u8 const> const q = e.head;
    if (h.family == proto::IpFamily::v4) {
        if (p[off::ipv4_tos] != q[off::ipv4_tos] || p[off::ipv4_ttl] != q[off::ipv4_ttl] ||
            (p[off::ipv4_flags_fragment] & ipv4_flags_mask) !=
                (q[off::ipv4_flags_fragment] & ipv4_flags_mask)) {
            return false;
        }
    } else {
        // Traffic class: the low nibble of byte 0 and the high nibble of
        // byte 1. The flow label may differ.
        if (p[0] != q[0] || (p[1] >> 4U) != (q[1] >> 4U) ||
            p[off::ipv6_hop_limit] != q[off::ipv6_hop_limit]) {
            return false;
        }
    }
    if (h.l4 == ip_proto::tcp) {
        if (h.l4_header_len != e.h.l4_header_len) {
            return false;
        }
        auto const opts =
            p.subspan(h.l4_offset() + tcp_min_header, h.l4_header_len - tcp_min_header);
        auto const eopts =
            q.subspan(e.h.l4_offset() + tcp_min_header, e.h.l4_header_len - tcp_min_header);
        if (!same_words(opts, eopts)) {
            return false;
        }
        if (load_be32(p, h.l4_offset() + off::tcp_acknowledgement) != e.ack ||
            load_be32(p, h.l4_offset() + off::tcp_sequence) != e.next_seq) {
            return false;
        }
    }
    return true;
}

u64 Coalescer::hash_of(FlowKey const& k) noexcept
{
    u64 h = 0;
    for (usize i = 0; i < k.addrs.size(); i += sizeof(u64)) {
        u64 w = 0;
        std::memcpy(&w, k.addrs.data() + i, sizeof w);
        h = mix(h, w);
    }
    h = mix(h, (u64{k.ports} << mix_shift) | (u64{k.family} << 8U) | k.l4);
    // The table index takes the low bits: fold the high ones down.
    return h ^ (h >> mix_shift);
}

Coalescer::Entry* Coalescer::find(FlowKey const& k, u64 hash) noexcept
{
    for (usize n = 0, i = hash % table_size; n < table_size; ++n, i = (i + 1) % table_size) {
        Entry& e = table_.at(i);
        if (!e.used) {
            return nullptr;
        }
        if (e.hash == hash && e.key == k) {
            return &e;
        }
    }
    return nullptr;
}

Coalescer::Entry* Coalescer::insert(FlowKey const& k, u64 hash, CoalescerSink& sink) noexcept
{
    for (usize n = 0, i = hash % table_size; n < table_size; ++n, i = (i + 1) % table_size) {
        Entry& e = table_.at(i);
        if (!e.used || !e.live) {
            used_ += e.used ? 0U : 1U;
            e.used = true;
            e.key = k;
            e.hash = hash;
            return &e;
        }
    }
    // Every slot holds packets: write the oldest and take its slot.
    Entry* oldest = table_.data();
    for (Entry& e : table_) {
        oldest = e.age < oldest->age ? &e : oldest;
    }
    write_entry(*oldest, sink);
    oldest->key = k;
    oldest->hash = hash;
    return oldest;
}

// Whether `p` is in the flow whose head `e` holds (addresses, ports).
[[gnu::always_inline]] inline bool Coalescer::same_flow(Entry const& e, std::span<u8 const> p,
                                                        InnerHeaders const& h) noexcept
{
    if (e.h.family != h.family || e.h.l4 != h.l4 || e.h.ip_header_len != h.ip_header_len) {
        return false;
    }
    std::span<u8 const> const q = e.head;
    u64 diff = 0;
    auto const word = [](std::span<u8 const> b, usize at) noexcept {
        u64 w = 0;
        std::memcpy(&w, b.subspan(at, sizeof w).data(), sizeof w);
        return w;
    };
    auto const word32 = [](std::span<u8 const> b, usize at) noexcept {
        u32 w = 0;
        std::memcpy(&w, b.subspan(at, sizeof w).data(), sizeof w);
        return w;
    };
    if (h.family == proto::IpFamily::v4) {
        diff = word(p, off::ipv4_source) ^ word(q, off::ipv4_source);
    } else {
        constexpr usize w = sizeof(u64);
        for (usize i = 0; i < 4; ++i) {
            diff |= word(p, off::ipv6_source + (i * w)) ^ word(q, off::ipv6_source + (i * w));
        }
    }
    diff |= word32(p, h.l4_offset()) ^ word32(q, h.l4_offset());
    return diff == 0;
}

void Coalescer::start(Entry& e, std::span<u8> p, InnerHeaders const& h) noexcept
{
    e.live = true;
    ++live_;
    e.age = clock_++;
    e.h = h;
    e.head = p;
    e.count = 1;
    e.ip_len = h.total_len;
    e.gso_size = static_cast<u16>(h.payload_len());
    e.closed = false;
    e.psh = false;
    if (h.l4 == ip_proto::tcp) {
        e.ack = load_be32(p, h.l4_offset() + off::tcp_acknowledgement);
        e.next_seq =
            load_be32(p, h.l4_offset() + off::tcp_sequence) + static_cast<u32>(h.payload_len());
        e.closed = (p[h.l4_offset() + off::tcp_flags] & tcp_flag::psh) != 0;
    }
}

void Coalescer::offer(std::span<u8> packet, InnerHeaders const& h, CoalescerSink& sink) noexcept
{
    // Fast path: the same flow as the last packet. Otherwise offer_slow.
    if (last_ != nullptr && last_->live && candidate(packet, h) && same_flow(*last_, packet, h)) {
        Entry& e = *last_;
        if (can_merge(e, packet, h)) {
            append(e, packet, h);
            return;
        }
        write_entry(e, sink);
        start(e, packet, h);
        return;
    }
    offer_slow(packet, h, sink);
}

[[gnu::always_inline]] inline void Coalescer::append(Entry& e, std::span<u8> packet,
                                                     InnerHeaders const& h) noexcept
{
    usize const pl = h.payload_len();
    e.tails.at(e.count - 1) = std::span<u8 const>(packet).subspan(h.payload_offset(), pl);
    ++e.count;
    e.ip_len += pl;
    if (h.l4 == ip_proto::tcp) {
        e.next_seq += static_cast<u32>(pl);
        e.psh = (packet[h.l4_offset() + off::tcp_flags] & tcp_flag::psh) != 0;
        e.closed = e.psh;
    }
    e.closed = e.closed || pl < e.gso_size;
}

void Coalescer::offer_slow(std::span<u8> packet, InnerHeaders const& h,
                           CoalescerSink& sink) noexcept
{
    if (!candidate(packet, h)) {
        if (h.l4 != 0) {
            // Keep this flow's order: what it has merged goes first.
            FlowKey const k = key_of(packet, h);
            Entry* const e = find(k, hash_of(k));
            if (e != nullptr && e->live) {
                write_entry(*e, sink);
            }
        }
        write_single(packet, sink);
        return;
    }
    FlowKey const k = key_of(packet, h);
    Entry* e = find(k, hash_of(k));
    if (e != nullptr && e->live) {
        if (can_merge(*e, packet, h)) {
            append(*e, packet, h);
            return;
        }
        write_entry(*e, sink);
    } else if (e == nullptr) {
        e = insert(k, hash_of(k), sink);
    }
    start(*e, packet, h);
    last_ = e;
}

void Coalescer::write_single(std::span<u8 const> p, CoalescerSink& sink) noexcept
{
    VnetHdr const vh{.flags = cfg_.single_flags};
    iov_[0] = p;
    sink.write(vh, std::span(iov_).first(1));
}

void Coalescer::write_entry(Entry& e, CoalescerSink& sink) noexcept
{
    e.live = false;
    --live_;
    if (e.count == 1) {
        write_single(e.head, sink);
        return;
    }
    InnerHeaders const& h = e.h;
    std::span<u8> const p = e.head;
    usize const l4_len = e.ip_len - h.ip_header_len;
    if (h.family == proto::IpFamily::v4) {
        store_be16(p, off::ipv4_total_length, static_cast<u16>(e.ip_len));
        store_be16(p, off::ipv4_checksum, 0);
        u16 const c = csum_fold(csum_scalar().partial(p.first(h.ip_header_len), 0));
        std::memcpy(p.subspan(off::ipv4_checksum, 2).data(), &c, sizeof c);
    } else {
        store_be16(p, off::ipv6_payload_length, static_cast<u16>(l4_len));
    }
    usize csum_at = off::tcp_checksum;
    if (h.l4 == ip_proto::tcp) {
        if (e.psh) {
            p[h.l4_offset() + off::tcp_flags] |= tcp_flag::psh; // the last segment's PSH
        }
    } else {
        store_be16(p, h.l4_offset() + off::udp_length, static_cast<u16>(l4_len));
        csum_at = off::udp_checksum;
    }
    u16 const ps = partial_pseudo(p, h, l4_len);
    std::memcpy(p.subspan(h.l4_offset() + csum_at, 2).data(), &ps, sizeof ps);

    VnetHdr const vh{.flags = vnet::needs_csum,
                     .gso_type = gso_type_of(h),
                     .hdr_len = static_cast<u16>(h.payload_offset()),
                     .gso_size = e.gso_size,
                     .csum_start = h.ip_header_len,
                     .csum_offset =
                         h.l4 == ip_proto::tcp ? vnet::csum_offset_tcp : vnet::csum_offset_udp};
    iov_[0] = p;
    for (usize i = 1; i < e.count; ++i) {
        iov_.at(i) = e.tails.at(i - 1);
    }
    sink.write(vh, std::span(iov_).first(e.count));
}

void Coalescer::flush(CoalescerSink& sink) noexcept
{
    if (used_ == 0) {
        return; // no entry since the last flush: a helper's wakeups flush often (0059)
    }
    std::array<Entry*, table_size> order{};
    usize n = 0;
    for (Entry& e : table_) {
        if (e.live) {
            order.at(n++) = &e;
        }
    }
    std::sort(order.begin(), order.begin() + static_cast<std::ptrdiff_t>(n),
              [](Entry const* a, Entry const* b) { return a->age < b->age; });
    for (usize i = 0; i < n; ++i) {
        write_entry(*order.at(i), sink);
    }
    for (Entry& e : table_) {
        e.used = false;
        e.live = false;
    }
    live_ = 0;
    used_ = 0;
    last_ = nullptr;
}

} // namespace styx::io
