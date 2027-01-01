// Feature 4 §2.1, §7: the vnet and inner-header validators against
// oracles from the document, on hand-made and mutated packets.

#include "styx/io/headers.hpp"

#include "must.hpp"
#include "styx/core/types.hpp"
#include "styx/proto/messages.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <optional>
#include <random>
#include <span>
#include <vector>

namespace styx::io {
namespace {

using test::must;

// §2.1's rules, written out independently of Wire.3d.
bool vnet_oracle(std::span<u8 const, vnet::size> b, usize packet_len)
{
    u8 const flags = b[0];
    u8 const gso = b[1];
    u16 const gso_size = static_cast<u16>(b[4] | (b[5] << 8U));
    u32 const start = static_cast<u32>(b[6] | (b[7] << 8U));
    u32 const offset = static_cast<u32>(b[8] | (b[9] << 8U));
    if (flags > vnet::data_valid) {
        return false;
    }
    if (gso != vnet::gso_none && gso != vnet::gso_tcpv4 && gso != vnet::gso_tcpv6 &&
        gso != vnet::gso_udp_l4) {
        return false;
    }
    if (gso != vnet::gso_none && (flags != vnet::needs_csum || gso_size == 0)) {
        return false;
    }
    if (flags == vnet::needs_csum) {
        if (offset != vnet::csum_offset_tcp && offset != vnet::csum_offset_udp) {
            return false;
        }
        if (u64{start} + offset + 2 > packet_len) {
            return false;
        }
    }
    return true;
}

std::array<u8, vnet::size> bytes_of(VnetHdr const& h)
{
    std::array<u8, vnet::size> b{};
    write_vnet_hdr(b, h);
    return b;
}

TEST(VnetHdr, RoundTripsLittleEndian)
{
    VnetHdr const h{.flags = vnet::needs_csum,
                    .gso_type = vnet::gso_tcpv4,
                    .hdr_len = 0x0134,
                    .gso_size = 1380,
                    .csum_start = 20,
                    .csum_offset = 16};
    auto const b = bytes_of(h);
    EXPECT_EQ(b[2], 0x34);
    EXPECT_EQ(b[3], 0x01);
    auto const p = must(parse_vnet_hdr(b, 65535));
    EXPECT_EQ(p.gso_size, 1380);
    EXPECT_EQ(p.csum_start, 20);
    EXPECT_EQ(p.csum_offset, 16);
    EXPECT_EQ(p.hdr_len, 0x0134);
}

TEST(VnetHdr, RejectsWhatSection21Forbids)
{
    VnetHdr const ok{.flags = vnet::needs_csum,
                     .gso_type = vnet::gso_tcpv6,
                     .hdr_len = 60,
                     .gso_size = 1200,
                     .csum_start = 40,
                     .csum_offset = 16};
    EXPECT_TRUE(parse_vnet_hdr(bytes_of(ok), 1000).has_value());

    auto with = [&](auto change) {
        VnetHdr h = ok;
        change(h);
        return parse_vnet_hdr(bytes_of(h), 1000).has_value();
    };
    EXPECT_FALSE(with([](VnetHdr& h) { h.gso_type = 0x81; })) << "ECN bit";
    EXPECT_FALSE(with([](VnetHdr& h) { h.gso_type = 3; })) << "UDP (UFO) is never set";
    EXPECT_FALSE(with([](VnetHdr& h) { h.gso_size = 0; })) << "GSO with no segment size";
    EXPECT_FALSE(with([](VnetHdr& h) { h.flags = vnet::data_valid; })) << "GSO, no partial csum";
    EXPECT_FALSE(with([](VnetHdr& h) { h.flags = 4; })) << "RSC_INFO";
    EXPECT_FALSE(with([](VnetHdr& h) { h.csum_offset = 10; })) << "not a TCP or UDP field";
    EXPECT_FALSE(with([](VnetHdr& h) { h.csum_start = 983; })) << "field past the end";
    EXPECT_TRUE(with([](VnetHdr& h) { h.csum_start = 982; })) << "field ends at the end";
    EXPECT_TRUE(with([](VnetHdr& h) { h.hdr_len = 0xFFFF; })) << "hdr_len is only a hint";
}

TEST(VnetHdr, MatchesTheOracleOnRandomHeaders)
{
    std::mt19937 rng(10); // NOLINT(cert-msc32-c,cert-msc51-cpp): reproducible
    std::uniform_int_distribution<unsigned> byte(0, 255);
    std::uniform_int_distribution<usize> len(0, 70000);
    std::array<u8, 6> const flags_pool{0, 1, 2, 3, 0x80, 1};
    std::array<u8, 7> const gso_pool{0, 1, 4, 5, 3, 0x81, 0};
    int accepted = 0;
    for (int i = 0; i < 200000; ++i) {
        std::array<u8, vnet::size> b{};
        for (auto& x : b) {
            x = static_cast<u8>(byte(rng));
        }
        // Bias towards the interesting values so both outcomes are common.
        b[0] = flags_pool.at(byte(rng) % flags_pool.size());
        b[1] = gso_pool.at(byte(rng) % gso_pool.size());
        if (byte(rng) % 2 == 0) {
            b[8] = (byte(rng) % 2 == 0) ? 16 : 6;
            b[9] = 0;
            b[7] = static_cast<u8>(byte(rng) % 2);
        }
        usize const n = len(rng);
        bool const want = vnet_oracle(b, n);
        ASSERT_EQ(parse_vnet_hdr(b, n).has_value(), want) << "case " << i;
        accepted += want ? 1 : 0;
    }
    EXPECT_GT(accepted, 1000);
}

// --- inner headers -------------------------------------------------------

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
std::vector<u8> ipv4_tcp(usize payload, usize ip_options = 0, usize tcp_options = 0)
{
    usize const ihl = 20 + ip_options;
    usize const thl = 20 + tcp_options;
    std::vector<u8> p(ihl + thl + payload, 0);
    p[0] = static_cast<u8>(0x40 | (ihl / 4));
    store_be16(p, off::ipv4_total_length, static_cast<u16>(p.size()));
    store_be16(p, off::ipv4_flags_fragment, 0x4000); // DF
    p[off::ipv4_ttl] = 64;
    p[off::ipv4_protocol] = ip_proto::tcp;
    p[ihl + 12] = static_cast<u8>((thl / 4) << 4U);
    p[ihl + off::tcp_flags] = tcp_flag::ack;
    return p;
}

std::vector<u8> ipv6_udp(usize payload)
{
    std::vector<u8> p(ipv6_header + udp_header + payload, 0);
    p[0] = 0x60;
    store_be16(p, off::ipv6_payload_length, static_cast<u16>(udp_header + payload));
    p[off::ipv6_next_header] = ip_proto::udp;
    p[off::ipv6_hop_limit] = 64;
    store_be16(p, ipv6_header + off::udp_length, static_cast<u16>(udp_header + payload));
    return p;
}

TEST(InnerHeaders, ParsesTcpOverIpv4WithOptions)
{
    auto p = ipv4_tcp(100, 8, 12);
    p.resize(p.size() + 13, 0); // pad16 zeros after the packet
    auto const h = must(parse_inner(p));
    EXPECT_EQ(h.family, proto::IpFamily::v4);
    EXPECT_EQ(h.ip_header_len, 28);
    EXPECT_EQ(h.l4, ip_proto::tcp);
    EXPECT_EQ(h.l4_header_len, 32);
    EXPECT_EQ(h.total_len, 28 + 32 + 100);
    EXPECT_EQ(h.payload_len(), 100U);
    EXPECT_FALSE(h.fragment);
}

TEST(InnerHeaders, ParsesUdpOverIpv6)
{
    auto const p = ipv6_udp(1200);
    auto const h = must(parse_inner(p));
    EXPECT_EQ(h.family, proto::IpFamily::v6);
    EXPECT_EQ(h.l4, ip_proto::udp);
    EXPECT_EQ(h.payload_offset(), 48U);
    EXPECT_EQ(h.payload_len(), 1200U);
}

TEST(InnerHeaders, RejectsOrDowngradesBrokenHeaders)
{
    {
        auto p = ipv4_tcp(10);
        p[0] = 0x44; // IHL 4: InnerIpv4 lets it through, §7 does not
        EXPECT_FALSE(parse_inner(p).has_value());
    }
    {
        auto p = ipv4_tcp(10);
        store_be16(p, off::ipv4_total_length, static_cast<u16>(p.size() + 1));
        EXPECT_FALSE(parse_inner(p).has_value()) << "total length past the bytes";
    }
    {
        auto p = ipv4_tcp(10, 40);
        p.resize(30);
        store_be16(p, off::ipv4_total_length, 30);
        EXPECT_FALSE(parse_inner(p).has_value()) << "options past the end";
    }
    {
        auto p = ipv4_tcp(10);
        p[20 + 12] = 0x40; // data offset 4 words
        auto const h = must(parse_inner(p), "a valid IP packet with a bad TCP header");
        EXPECT_EQ(h.l4, 0);
    }
    {
        auto p = ipv4_tcp(10);
        p[20 + 12] = 0xF0; // 60-byte header in a 30-byte segment
        EXPECT_EQ(must(parse_inner(p)).l4, 0);
    }
    {
        auto p = ipv4_tcp(10);
        store_be16(p, off::ipv4_flags_fragment, 0x2000); // MF
        auto const h = must(parse_inner(p));
        EXPECT_TRUE(h.fragment);
        EXPECT_EQ(h.l4, 0);
    }
    {
        auto p = ipv6_udp(10);
        store_be16(p, ipv6_header + off::udp_length, 7);
        EXPECT_EQ(must(parse_inner(p)).l4, 0) << "UDP length below the header";
        store_be16(p, ipv6_header + off::udp_length, 19);
        EXPECT_EQ(must(parse_inner(p)).l4, 0) << "UDP length past the segment";
        store_be16(p, ipv6_header + off::udp_length, 12);
        EXPECT_EQ(must(parse_inner(p)).l4, ip_proto::udp) << "shorter is allowed (§7)";
    }
    {
        auto p = ipv6_udp(10);
        p[off::ipv6_next_header] = 0; // hop-by-hop options first
        EXPECT_EQ(must(parse_inner(p)).l4, 0);
    }
    EXPECT_FALSE(parse_inner({}).has_value());
    std::vector<u8> const v5(40, 0x50);
    EXPECT_FALSE(parse_inner(v5).has_value());
}

// An oracle for parse_inner on IPv4/TCP, applied to random mutations of a
// valid packet's header bytes.
std::optional<InnerHeaders> inner_oracle_v4(std::span<u8 const> p)
{
    if (p.size() < 20 || (p[0] >> 4U) != 4) {
        return std::nullopt;
    }
    usize const ihl = (usize{p[0]} & 0x0FU) * 4;
    usize const total = load_be16(p, 2);
    if (ihl < 20 || ihl > p.size() || total < ihl || total > p.size()) {
        return std::nullopt;
    }
    InnerHeaders h;
    h.ip_header_len = static_cast<u8>(ihl);
    h.total_len = static_cast<u16>(total);
    h.fragment = (load_be16(p, 6) & 0x3FFFU) != 0;
    usize const seg = total - ihl;
    if (!h.fragment && p[9] == ip_proto::tcp && seg >= 20) {
        usize const thl = (usize{p[ihl + 12]} >> 4U) * 4;
        if (thl >= 20 && thl <= seg) {
            h.l4 = ip_proto::tcp;
            h.l4_header_len = static_cast<u8>(thl);
        }
    }
    if (!h.fragment && p[9] == ip_proto::udp && seg >= 8) {
        usize const ul = load_be16(p, ihl + 4);
        if (ul >= 8 && ul <= seg) {
            h.l4 = ip_proto::udp;
            h.l4_header_len = 8;
        }
    }
    return h;
}

TEST(InnerHeaders, MatchesTheOracleOnMutatedIpv4)
{
    std::mt19937 rng(7); // NOLINT(cert-msc32-c,cert-msc51-cpp): reproducible
    std::uniform_int_distribution<unsigned> byte(0, 255);
    for (int i = 0; i < 100000; ++i) {
        auto p = ipv4_tcp(byte(rng) % 64, usize{4} * (byte(rng) % 3), usize{4} * (byte(rng) % 4));
        p.resize(p.size() + (byte(rng) % 20), 0);
        // Mutate 1 to 3 bytes of the first 48.
        unsigned const k = 1 + (byte(rng) % 3);
        for (unsigned j = 0; j < k; ++j) {
            p.at(byte(rng) % std::min<usize>(48, p.size())) = static_cast<u8>(byte(rng));
        }
        if (byte(rng) % 4 == 0) {
            p.at(9) = ip_proto::udp;
        }
        if ((p[0] >> 4U) != 4) {
            continue;
        }
        auto const got = parse_inner(p);
        auto const want = inner_oracle_v4(p);
        ASSERT_EQ(got.has_value(), want.has_value()) << "case " << i;
        if (got && want) {
            EXPECT_EQ(got->ip_header_len, want->ip_header_len) << i;
            EXPECT_EQ(got->total_len, want->total_len) << i;
            EXPECT_EQ(got->fragment, want->fragment) << i;
            EXPECT_EQ(got->l4, want->l4) << i;
            EXPECT_EQ(got->l4_header_len, want->l4_header_len) << i;
        }
    }
}

// Feature 5 M1b (decision 0057): parse_in_run accepts a later packet exactly
// when parse_inner gives it the run's header shape, and then agrees with it.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
std::vector<u8> tcp_packet(std::mt19937& rng, bool v4, usize ip_opts, usize tcp_opts, usize payload)
{
    usize const ip_len = v4 ? 20 + ip_opts : 40;
    usize const l4_len = 20 + tcp_opts;
    std::vector<u8> p(ip_len + l4_len + payload);
    for (auto& b : p) {
        b = static_cast<u8>(rng());
    }
    if (v4) {
        p[0] = static_cast<u8>(0x40 | (ip_len / 4));
        store_be16(p, off::ipv4_total_length, static_cast<u16>(p.size()));
        store_be16(p, off::ipv4_flags_fragment, 0x4000);
        p[off::ipv4_protocol] = ip_proto::tcp;
    } else {
        p[0] = static_cast<u8>(0x60 | (rng() % 16));
        store_be16(p, off::ipv6_payload_length, static_cast<u16>(p.size() - 40));
        p[off::ipv6_next_header] = ip_proto::tcp;
    }
    p[ip_len + 12] = static_cast<u8>(((l4_len / 4) << 4U) | (rng() % 8 == 0 ? rng() % 16 : 0));
    return p;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST(InnerHeaders, RunParseMatchesParseInner)
{
    std::mt19937 rng(57); // NOLINT(cert-msc32-c,cert-msc51-cpp): reproducible
    usize accepted = 0;
    for (int c = 0; c < 20'000; ++c) {
        bool const v4 = rng() % 2 == 0;
        usize const ip_opts = v4 ? 4 * (rng() % 3) : 0;
        usize const tcp_opts = 4 * (rng() % 4);
        auto const p0 = tcp_packet(rng, v4, ip_opts, tcp_opts, 1 + (rng() % 1400));
        auto const h0 = must(parse_inner(p0));
        InnerRun const run = run_of(p0, h0);
        ASSERT_NE(run.doff, 0);
        // Mostly true run members, some with a header byte or the length changed.
        auto p1 = rng() % 4 == 0 ? tcp_packet(rng, rng() % 2 == 0, 4 * (rng() % 3), 4 * (rng() % 4),
                                              rng() % 1400)
                                 : tcp_packet(rng, v4, ip_opts, tcp_opts, rng() % 1400);
        if (rng() % 3 == 0) {
            usize const at = rng() % std::min<usize>(p1.size(), 80);
            p1[at] = static_cast<u8>(rng());
        }
        if (rng() % 8 == 0) {
            p1.resize(rng() % (p1.size() + 1));
        }
        auto const got = parse_in_run(p1, run);
        auto const want = p1.empty() ? std::nullopt : parse_inner(p1);
        bool const may = want && want->total_len == p1.size() && want->family == h0.family &&
                         want->l4 == ip_proto::tcp && !want->fragment &&
                         want->ip_header_len == h0.ip_header_len &&
                         p1[want->l4_offset() + 12] == run.doff && (!v4 || p1[0] == run.vihl);
        ASSERT_EQ(got.has_value(), may) << "case " << c;
        if (got && want) {
            accepted += 1;
            EXPECT_EQ(got->family, want->family);
            EXPECT_EQ(got->ip_header_len, want->ip_header_len);
            EXPECT_EQ(got->l4, want->l4);
            EXPECT_EQ(got->l4_header_len, want->l4_header_len);
            EXPECT_EQ(got->total_len, want->total_len);
            EXPECT_EQ(got->fragment, want->fragment);
        }
    }
    EXPECT_GT(accepted, 5'000U) << "the run path should take most true members";
}

} // namespace
} // namespace styx::io
