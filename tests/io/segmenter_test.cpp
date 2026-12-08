// Feature 4 §11.1: the segmenter. Random TCP and UDP super-packets, IPv4
// and IPv6, MSS 88 to 9,000, lengths up to 65,535, PSH, FIN and CWR on the
// original: every segment re-parses, its IP and transport checksums verify
// with an independent byte-at-a-time reference, sequence numbers and IDs
// are contiguous, flags follow §3.2, payloads concatenate to the original,
// padding is zero, and output chunking at a segment limit and at a buffer
// limit gives the same bytes.

#include "styx/io/segmenter.hpp"

#include "must.hpp"
#include "styx/core/types.hpp"
#include "styx/io/csum.hpp"
#include "styx/io/headers.hpp"
#include "styx/proto/messages.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <initializer_list>
#include <random>
#include <span>
#include <vector>

namespace styx::io {
namespace {

using test::must;

// RFC 1071 over the concatenation of `parts`, byte by byte (all parts but
// the last have even length). Returns the folded sum, not complemented:
// 0xFFFF for data whose checksum field is right.
u16 ones_sum(std::initializer_list<std::span<u8 const>> parts)
{
    u64 sum = 0;
    usize pos = 0;
    for (auto p : parts) {
        for (u8 const b : p) {
            sum += (pos % 2 == 0) ? (u32{b} << 8U) : u32{b};
            ++pos;
        }
    }
    while ((sum >> 16U) != 0) {
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }
    return static_cast<u16>(sum);
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
std::vector<u8> pseudo(std::span<u8 const> ip, proto::IpFamily f, u8 proto_, usize l4_len)
{
    std::vector<u8> b;
    if (f == proto::IpFamily::v4) {
        b.assign(ip.begin() + 12, ip.begin() + 20);
        b.push_back(0);
        b.push_back(proto_);
        b.push_back(static_cast<u8>(l4_len >> 8U));
        b.push_back(static_cast<u8>(l4_len & 0xFFU));
    } else {
        b.assign(ip.begin() + 8, ip.begin() + 40);
        b.push_back(static_cast<u8>(l4_len >> 24U));
        b.push_back(static_cast<u8>(l4_len >> 16U));
        b.push_back(static_cast<u8>(l4_len >> 8U));
        b.push_back(static_cast<u8>(l4_len & 0xFFU));
        b.insert(b.end(), {0, 0, 0, proto_});
    }
    return b;
}

struct Original {
    std::vector<u8> packet;
    VnetHdr vh;
    proto::IpFamily family = proto::IpFamily::v4;
    u8 l4 = ip_proto::tcp;
    usize ip_len = 0;
    usize l4_len = 0;
};

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
Original make(std::mt19937& rng, proto::IpFamily f, u8 l4, usize payload, u16 mss, u8 tcp_flags)
{
    std::uniform_int_distribution<unsigned> byte(0, 255);
    Original o;
    o.family = f;
    o.l4 = l4;
    o.ip_len = f == proto::IpFamily::v4 ? 20 + (4 * (byte(rng) % 3)) : 40;
    o.l4_len = l4 == ip_proto::tcp ? 20 + (4 * (byte(rng) % 4)) : 8;
    o.packet.resize(o.ip_len + o.l4_len + payload);
    for (auto& b : o.packet) {
        b = static_cast<u8>(byte(rng));
    }
    auto& p = o.packet;
    if (f == proto::IpFamily::v4) {
        p[0] = static_cast<u8>(0x40 | (o.ip_len / 4));
        store_be16(p, off::ipv4_total_length, static_cast<u16>(p.size()));
        store_be16(p, off::ipv4_flags_fragment, 0x4000);
        p[off::ipv4_protocol] = l4;
    } else {
        p[0] = 0x60;
        store_be16(p, off::ipv6_payload_length, static_cast<u16>(p.size() - 40));
        p[off::ipv6_next_header] = l4;
    }
    if (l4 == ip_proto::tcp) {
        p[o.ip_len + 12] = static_cast<u8>((o.l4_len / 4) << 4U);
        p[o.ip_len + off::tcp_flags] = tcp_flags;
    } else {
        store_be16(p, o.ip_len + off::udp_length, static_cast<u16>(p.size() - o.ip_len));
    }
    u8 gso_type = f == proto::IpFamily::v4 ? vnet::gso_tcpv4 : vnet::gso_tcpv6;
    if (l4 == ip_proto::udp) {
        gso_type = vnet::gso_udp_l4;
    }
    o.vh =
        VnetHdr{.flags = vnet::needs_csum,
                .gso_type = gso_type,
                .hdr_len = static_cast<u16>(o.ip_len + o.l4_len),
                .gso_size = mss,
                .csum_start = static_cast<u16>(o.ip_len),
                .csum_offset = l4 == ip_proto::tcp ? vnet::csum_offset_tcp : vnet::csum_offset_udp};
    return o;
}

// Segments `o` with kernel set `k`, `limit` segments per call and an
// output buffer of `cap` bytes, and checks everything §3.2 says.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void check(CsumKernels const& k, Original const& o, usize limit, usize cap, usize mtu)
{
    auto const sp = plan_segments(o.vh, o.packet);
    ASSERT_TRUE(sp.has_value());
    usize const payload = o.packet.size() - o.ip_len - o.l4_len;
    ASSERT_EQ(sp->count, (payload + o.vh.gso_size - 1) / o.vh.gso_size);

    SegmentLayout const layout{.head_room = 16, .tail_room = 16, .mtu = mtu};
    std::vector<u8> joined;
    usize i = 0;
    u8 const flags0 = o.l4 == ip_proto::tcp ? o.packet[o.ip_len + off::tcp_flags] : 0;
    while (i < sp->count) {
        std::vector<u8> out(cap, 0xEE);
        std::vector<Segment> segs(limit);
        auto const n = segment(k, o.vh, *sp, o.packet, layout, i, out, segs);
        ASSERT_TRUE(n.has_value());
        ASSERT_GT(*n, 0U);
        usize stride = 0;
        for (usize s = 0; s < *n; ++s, ++i) {
            Segment const& g = segs[s];
            bool const last = i + 1 == sp->count;
            if (s > 0) {
                EXPECT_EQ(g.offset - segs[s - 1].offset, stride) << "fixed stride";
            }
            stride = 16 + g.padded_len + 16;
            EXPECT_EQ(g.padded_len, padded_length(g.inner_len, mtu));
            auto const seg = std::span<u8 const>(out).subspan(g.offset + 16, g.padded_len);
            EXPECT_TRUE(std::ranges::all_of(seg.subspan(g.inner_len), [](u8 b) { return b == 0; }))
                << "pad16 zeros";
            auto const inner = seg.first(g.inner_len);
            auto const h = must(parse_inner(inner)); // "segment " << i
            ASSERT_EQ(h.l4, o.l4);
            EXPECT_EQ(h.total_len, g.inner_len);
            if (!last) {
                EXPECT_EQ(h.payload_len(), o.vh.gso_size);
            }
            if (o.family == proto::IpFamily::v4) {
                EXPECT_EQ(ones_sum({inner.first(h.ip_header_len)}), 0xFFFF) << "IPv4 header csum";
                EXPECT_EQ(load_be16(inner, off::ipv4_id),
                          static_cast<u16>(load_be16(o.packet, off::ipv4_id) + i));
            }
            auto const l4 = inner.subspan(h.ip_header_len);
            auto const ps = pseudo(inner, o.family, o.l4, l4.size());
            EXPECT_EQ(ones_sum({ps, l4}), 0xFFFF) << "transport csum, segment " << i;
            if (o.l4 == ip_proto::tcp) {
                EXPECT_EQ(load_be32(l4, off::tcp_sequence),
                          load_be32(o.packet, o.ip_len + off::tcp_sequence) +
                              static_cast<u32>(i * o.vh.gso_size));
                u8 const f = l4[off::tcp_flags];
                u8 want = flags0;
                if (!last) {
                    want = static_cast<u8>(want & ~(tcp_flag::fin | tcp_flag::psh));
                }
                if (i != 0) {
                    want = static_cast<u8>(want & ~tcp_flag::cwr);
                }
                EXPECT_EQ(f, want) << "segment " << i;
                // Everything else in the TCP header is the original's.
                EXPECT_TRUE(std::ranges::equal(
                    l4.subspan(off::tcp_acknowledgement, 5),
                    std::span<u8 const>(o.packet).subspan(o.ip_len + off::tcp_acknowledgement, 5)));
            } else {
                EXPECT_EQ(load_be16(l4, off::udp_length), l4.size());
                EXPECT_NE(load_be16(l4, off::udp_checksum), 0) << "0 is written as 0xFFFF";
            }
            auto const pl = inner.subspan(h.payload_offset());
            joined.insert(joined.end(), pl.begin(), pl.end());
        }
    }
    EXPECT_TRUE(
        std::ranges::equal(joined, std::span<u8 const>(o.packet).subspan(o.ip_len + o.l4_len)))
        << "payloads concatenate to the original";
}

std::vector<CsumKernels> kernels()
{
    std::vector<CsumKernels> k{csum_scalar()};
    if (csum_avx2().partial != nullptr) {
        k.push_back(csum_avx2());
    }
    return k;
}

TEST(Segmenter, RandomSuperPacketsSplitPerSection32)
{
    std::mt19937 rng(332); // NOLINT(cert-msc32-c,cert-msc51-cpp): reproducible
    std::uniform_int_distribution<unsigned> pick(0, 1U << 30U);
    std::array<u8, 5> const flag_sets{
        tcp_flag::ack, tcp_flag::ack | tcp_flag::psh, tcp_flag::ack | tcp_flag::fin | tcp_flag::psh,
        tcp_flag::ack | tcp_flag::cwr,
        tcp_flag::ack | tcp_flag::cwr | tcp_flag::psh | tcp_flag::fin};
    for (auto const& k : kernels()) {
        for (int c = 0; c < 300; ++c) {
            auto const f = pick(rng) % 2 == 0 ? proto::IpFamily::v4 : proto::IpFamily::v6;
            u8 const l4 = pick(rng) % 3 == 0 ? ip_proto::udp : ip_proto::tcp;
            auto const mss = static_cast<u16>(88 + (pick(rng) % (9000 - 88 + 1)));
            usize const hdr_max = 60 + 60;
            usize const payload = 1 + (pick(rng) % (65535 - hdr_max));
            auto const o =
                make(rng, f, l4, payload, mss, flag_sets.at(pick(rng) % flag_sets.size()));
            usize const mtu = 9200;
            // Whole, then chunked by segment count, then by buffer size.
            check(k, o, 1024, 1U << 22U, mtu);
            check(k, o, 1 + (pick(rng) % 64), 1U << 22U, mtu);
            check(k, o, 1024,
                  (16 + padded_length(o.ip_len + o.l4_len + mss, mtu) + 16) * (1 + (pick(rng) % 8)),
                  mtu);
        }
    }
}

TEST(Segmenter, SmallMssAndPadToMtu)
{
    std::mt19937 rng(536); // NOLINT(cert-msc32-c,cert-msc51-cpp): reproducible
    for (auto const& k : kernels()) {
        // 64 KiB at MSS 536: 123 segments (§3.1's example).
        usize const payload = 65535 - 60;
        auto const o = make(rng, proto::IpFamily::v4, ip_proto::tcp, payload, 536, tcp_flag::ack);
        auto const sp = plan_segments(o.vh, o.packet);
        ASSERT_TRUE(sp.has_value());
        EXPECT_EQ(sp->count, (payload + 535U) / 536U);
        check(k, o, 64, 1U << 20U, 1420);
        // Segments at the MTU are not padded past it.
        auto const big = make(rng, proto::IpFamily::v6, ip_proto::tcp, 14000, 1360, tcp_flag::ack);
        check(k, big, 64, 1U << 20U, 1420);
    }
}

TEST(Segmenter, UdpChecksumZeroIsWrittenAsFfff)
{
    // Make a UDP segment whose checksum computes to 0: segment once, then
    // add the checksum found to the 2-byte payload, which brings the sum
    // to 0xFFFF and the checksum to 0.
    std::mt19937 rng(768); // NOLINT(cert-msc32-c,cert-msc51-cpp): reproducible
    for (auto const& k : kernels()) {
        for (auto const f : {proto::IpFamily::v4, proto::IpFamily::v6}) {
            auto o = make(rng, f, ip_proto::udp, 2, 1400, 0);
            std::vector<u8> out(4096);
            std::array<Segment, 1> segs{};
            ASSERT_EQ(segment(k, o.vh, *plan_segments(o.vh, o.packet), o.packet, {}, 0, out, segs)
                          .value_or(0),
                      1U);
            usize const pl = o.ip_len + 8;
            u16 const c =
                load_be16(std::span<u8 const>(out).subspan(16), o.ip_len + off::udp_checksum);
            u32 w = u32{load_be16(o.packet, pl)} + c;
            w = (w & 0xFFFFU) + (w >> 16U);
            store_be16(o.packet, pl, static_cast<u16>(w));
            ASSERT_EQ(segment(k, o.vh, *plan_segments(o.vh, o.packet), o.packet, {}, 0, out, segs)
                          .value_or(0),
                      1U);
            EXPECT_EQ(load_be16(std::span<u8 const>(out).subspan(16), o.ip_len + off::udp_checksum),
                      0xFFFF);
            check(k, o, 1, 4096, 1420);
        }
    }
}

TEST(Segmenter, SinglePacketsKeepTheirBytesAndFinishPartialChecksums)
{
    std::mt19937 rng(1); // NOLINT(cert-msc32-c,cert-msc51-cpp): reproducible
    for (auto const& k : kernels()) {
        auto o = make(rng, proto::IpFamily::v6, ip_proto::tcp, 300, 1400, tcp_flag::ack);
        // A partial checksum as the kernel leaves it: the pseudo-header
        // sum, not complemented, in the checksum field.
        auto& p = o.packet;
        store_be16(p, 40 + off::tcp_checksum, 0);
        auto const ps = pseudo(p, proto::IpFamily::v6, ip_proto::tcp, p.size() - 40);
        store_be16(p, 40 + off::tcp_checksum, ones_sum({ps}));
        VnetHdr const vh{.flags = vnet::needs_csum,
                         .gso_type = vnet::gso_none,
                         .csum_start = 40,
                         .csum_offset = 16};
        auto const sp = plan_segments(vh, p);
        ASSERT_TRUE(sp.has_value());
        EXPECT_EQ(sp->count, 1U);
        std::vector<u8> out(2048);
        std::array<Segment, 4> segs{};
        ASSERT_EQ(segment(k, vh, *sp, p, {}, 0, out, segs).value_or(0), 1U);
        auto const inner = std::span<u8 const>(out).subspan(16, p.size());
        auto const l4 = inner.subspan(40);
        EXPECT_EQ(ones_sum({ps, l4}), 0xFFFF);
        EXPECT_TRUE(
            std::ranges::equal(inner.first(40 + off::tcp_checksum), std::span(p).first(56)));

        // No flag: the bytes go out untouched.
        VnetHdr const plain{};
        ASSERT_EQ(segment(k, plain, *plan_segments(plain, p), p, {}, 0, out, segs).value_or(0), 1U);
        EXPECT_TRUE(std::ranges::equal(std::span<u8 const>(out).subspan(16, p.size()), p));
    }
}

TEST(Segmenter, RefusesHeadersThatDisagree)
{
    std::mt19937 rng(2); // NOLINT(cert-msc32-c,cert-msc51-cpp): reproducible
    auto o = make(rng, proto::IpFamily::v4, ip_proto::tcp, 3000, 1000, tcp_flag::ack);
    auto with = [&](auto change) {
        VnetHdr vh = o.vh;
        change(vh);
        return plan_segments(vh, o.packet);
    };
    EXPECT_EQ(with([](VnetHdr& v) { v.gso_type = vnet::gso_tcpv6; }).error(),
              SegmentError::bad_header);
    EXPECT_EQ(with([](VnetHdr& v) { v.gso_type = vnet::gso_udp_l4; }).error(),
              SegmentError::bad_header);
    EXPECT_EQ(with([](VnetHdr& v) { v.csum_start = 24; }).error(), SegmentError::bad_header);
    EXPECT_EQ(with([](VnetHdr& v) { v.csum_offset = 6; }).error(), SegmentError::bad_header);
    auto frag = o;
    store_be16(frag.packet, off::ipv4_flags_fragment, 0x2000);
    EXPECT_EQ(plan_segments(frag.vh, frag.packet).error(), SegmentError::not_segmentable);

    auto const sp = plan_segments(o.vh, o.packet);
    ASSERT_TRUE(sp.has_value());
    std::vector<u8> tiny(100);
    std::array<Segment, 4> segs{};
    EXPECT_EQ(segment(csum_scalar(), o.vh, *sp, o.packet, {}, 0, tiny, segs).error(),
              SegmentError::out_too_small);
}

} // namespace
} // namespace styx::io
