// Feature 4 §11.1: the coalescer. Random interleavings of packets from up
// to 40 flows, with gaps, duplicates, reordering, PSH, differing ECN bits,
// TCP options, IPv4 options and non-candidate packets, flushed at random
// points. Every write is split back the way the kernel would split it, and
// then (a) each flow's packets come out as they went in, in order; (b) no
// write mixes flows (a mixed write cannot split back into the inputs);
// (c) every merged write obeys §6's limits, its IPv4 header checksum
// verifies and its transport checksum field holds the pseudo-header sum.

#include "styx/io/coalescer.hpp"

#include "must.hpp"
#include "styx/core/types.hpp"
#include "styx/io/headers.hpp"
#include "styx/proto/messages.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <random>
#include <span>
#include <utility>
#include <vector>

namespace styx::io {
namespace {

using test::must;

u16 ones_sum(std::span<u8 const> a, std::span<u8 const> b = {})
{
    u64 sum = 0;
    usize pos = 0;
    for (auto part : {a, b}) {
        for (u8 const x : part) {
            sum += (pos % 2 == 0) ? (u32{x} << 8U) : u32{x};
            ++pos;
        }
    }
    while ((sum >> 16U) != 0) {
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }
    return static_cast<u16>(sum);
}

// What one packet means to its flow: compared input against output.
struct Unit {
    int flow = -1;
    std::vector<u8> bytes; // non-candidates and anything not TCP/UDP: the whole packet
    u32 seq = 0;
    u8 flags = 0;
    u8 tos = 0;
    u8 ttl = 0;
    std::vector<u8> options;
    std::vector<u8> payload;
    friend bool operator==(Unit const&, Unit const&) = default;
};

struct Flow {
    proto::IpFamily family = proto::IpFamily::v4;
    u8 l4 = ip_proto::tcp;
    std::array<u8, 32> addrs{};
    u16 sport = 0;
    u16 dport = 0;
    u32 seq = 0;
    u32 ack = 0;
    u16 mss = 0;
    usize tcp_opts = 0;
};

// NOLINTBEGIN(bugprone-easily-swappable-parameters): header fields, named at each call
std::vector<u8> build(Flow const& f, std::span<u8 const> payload, u8 flags, u8 tos, u8 ttl,
                      std::span<u8 const> opts, usize ip_opts, u32 seq)
// NOLINTEND(bugprone-easily-swappable-parameters)
{
    usize const ihl = f.family == proto::IpFamily::v4 ? 20 + ip_opts : 40;
    usize const l4h = f.l4 == ip_proto::tcp ? 20 + opts.size() : 8;
    std::vector<u8> p(ihl + l4h + payload.size(), 0);
    if (f.family == proto::IpFamily::v4) {
        p[0] = static_cast<u8>(0x40 | (ihl / 4));
        p[1] = tos;
        store_be16(p, 2, static_cast<u16>(p.size()));
        store_be16(p, 6, 0x4000);
        p[8] = ttl;
        p[9] = f.l4;
        std::copy_n(f.addrs.begin(), 8, p.begin() + 12);
        store_be16(p, 10, static_cast<u16>(~ones_sum(std::span(p).first(ihl))));
    } else {
        p[0] = static_cast<u8>(0x60 | (tos >> 4U));
        p[1] = static_cast<u8>((tos & 0x0FU) << 4U);
        store_be16(p, 4, static_cast<u16>(p.size() - 40));
        p[6] = f.l4;
        p[7] = ttl;
        std::copy_n(f.addrs.begin(), 32, p.begin() + 8);
    }
    store_be16(p, ihl, f.sport);
    store_be16(p, ihl + 2, f.dport);
    if (f.l4 == ip_proto::tcp) {
        store_be32(p, ihl + 4, seq);
        store_be32(p, ihl + 8, f.ack);
        p[ihl + 12] = static_cast<u8>((l4h / 4) << 4U);
        p[ihl + 13] = flags;
        std::ranges::copy(opts, p.begin() + static_cast<std::ptrdiff_t>(ihl + 20));
    } else {
        store_be16(p, ihl + 4, static_cast<u16>(l4h + payload.size()));
    }
    std::ranges::copy(payload, p.begin() + static_cast<std::ptrdiff_t>(ihl + l4h));
    return p;
}

int flow_of(std::span<u8 const> p, InnerHeaders const& h, std::vector<Flow> const& flows)
{
    for (usize i = 0; i < flows.size(); ++i) {
        Flow const& f = flows[i];
        if (f.family != h.family || f.l4 != h.l4) {
            continue;
        }
        usize const an = f.family == proto::IpFamily::v4 ? 8 : 32;
        usize const ao = f.family == proto::IpFamily::v4 ? 12 : 8;
        if (std::ranges::equal(p.subspan(ao, an), std::span(f.addrs).first(an)) &&
            load_be16(p, h.l4_offset()) == f.sport && load_be16(p, h.l4_offset() + 2) == f.dport) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

Unit unit_of(std::span<u8 const> p, std::vector<Flow> const& flows, bool whole)
{
    Unit u;
    auto const h = parse_inner(p);
    EXPECT_TRUE(h.has_value());
    if (!h || h->l4 == 0 || whole) {
        u.bytes.assign(p.begin(), p.end());
        u.flow = h && h->l4 != 0 ? flow_of(p, *h, flows) : -2;
        return u;
    }
    u.flow = flow_of(p, *h, flows);
    if (h->family == proto::IpFamily::v4) {
        u.tos = p[1];
        u.ttl = p[8];
    } else {
        u.tos = static_cast<u8>(((p[0] & 0x0FU) << 4U) | (p[1] >> 4U));
        u.ttl = p[7];
    }
    if (h->l4 == ip_proto::tcp) {
        u.seq = load_be32(p, h->l4_offset() + 4);
        u.flags = p[h->l4_offset() + 13];
        auto const o = p.subspan(h->l4_offset() + 20, h->l4_header_len - 20U);
        u.options.assign(o.begin(), o.end());
    }
    auto const pl = p.subspan(h->payload_offset(), h->payload_len());
    u.payload.assign(pl.begin(), pl.end());
    return u;
}

class Recorder final : public CoalescerSink {
public:
    explicit Recorder(std::vector<Flow> const& flows, usize max_segments)
        : flows_(flows)
        , max_segments_(max_segments)
    {
    }

    void write(VnetHdr const& vh, std::span<std::span<u8 const> const> pieces) noexcept override
    {
        std::vector<u8> pkt;
        for (auto pc : pieces) {
            pkt.insert(pkt.end(), pc.begin(), pc.end());
        }
        if (vh.gso_type == vnet::gso_none) {
            EXPECT_EQ(pieces.size(), 1U);
            EXPECT_EQ(vh.flags, single_flags);
            auto const h = parse_inner(pkt);
            bool const whole =
                !h || h->l4 == 0 || !candidate_shape(pkt, *h) || (h->l4 == ip_proto::udp && !udp);
            out.push_back(unit_of(pkt, flows_, whole));
            return;
        }
        ++merged;
        EXPECT_LE(pieces.size(), max_segments_);
        EXPECT_LE(pkt.size(), 65535U);
        auto const parsed = parse_inner(pkt);
        if (!parsed) { // noexcept: report, do not throw
            ADD_FAILURE() << "a merged write does not parse";
            return;
        }
        InnerHeaders const& h = *parsed;
        EXPECT_EQ(h.total_len, pkt.size());
        EXPECT_EQ(vh.flags, vnet::needs_csum);
        EXPECT_EQ(vh.csum_start, h.ip_header_len);
        EXPECT_EQ(vh.hdr_len, h.payload_offset());
        auto const hdrs = std::span<u8 const>(pkt).first(h.payload_offset());
        if (h.family == proto::IpFamily::v4) {
            EXPECT_EQ(vh.gso_type, h.l4 == ip_proto::tcp ? vnet::gso_tcpv4 : vnet::gso_udp_l4);
            EXPECT_EQ(ones_sum(hdrs.first(h.ip_header_len)), 0xFFFF) << "IPv4 header checksum";
        }
        // The transport field: the pseudo-header sum (not complemented).
        std::vector<u8> ps;
        usize const l4_len = pkt.size() - h.ip_header_len;
        if (h.family == proto::IpFamily::v4) {
            ps.assign(pkt.begin() + 12, pkt.begin() + 20);
            ps.insert(ps.end(), {0, h.l4, static_cast<u8>(l4_len >> 8U), static_cast<u8>(l4_len)});
        } else {
            ps.assign(pkt.begin() + 8, pkt.begin() + 40);
            ps.insert(ps.end(),
                      {static_cast<u8>(l4_len >> 24U), static_cast<u8>(l4_len >> 16U),
                       static_cast<u8>(l4_len >> 8U), static_cast<u8>(l4_len), 0, 0, 0, h.l4});
        }
        usize const at = h.l4_offset() + (h.l4 == ip_proto::tcp ? 16 : 6);
        EXPECT_EQ(load_be16(pkt, at), ones_sum(ps));
        // Split back as the kernel does and record each segment.
        usize const pl = h.payload_len();
        usize const n = (pl + vh.gso_size - 1) / vh.gso_size;
        EXPECT_EQ(n, pieces.size());
        Unit const head = unit_of(pkt, flows_, false);
        for (usize i = 0; i < n; ++i) {
            Unit u = head;
            usize const from = i * vh.gso_size;
            usize const len = std::min<usize>(vh.gso_size, pl - from);
            u.payload.assign(head.payload.begin() + static_cast<std::ptrdiff_t>(from),
                             head.payload.begin() + static_cast<std::ptrdiff_t>(from + len));
            if (h.l4 == ip_proto::tcp) {
                u.seq = head.seq + static_cast<u32>(from);
                if (i + 1 != n) {
                    u.flags = static_cast<u8>(u.flags & ~tcp_flag::psh);
                }
            }
            out.push_back(u);
        }
    }

    static bool candidate_shape(std::span<u8 const> p, InnerHeaders const& h)
    {
        if (h.payload_len() == 0 || (h.family == proto::IpFamily::v4 && h.ip_header_len != 20)) {
            return false;
        }
        if (h.l4 == ip_proto::tcp) {
            u8 const f = p[h.l4_offset() + 13];
            return f == tcp_flag::ack || f == (tcp_flag::ack | tcp_flag::psh);
        }
        return true;
    }

    // Read and set by the test directly: this is a test recorder.
    std::vector<Unit> out; // NOLINT(*-non-private-member-variables-in-classes)
    usize merged = 0;      // NOLINT(*-non-private-member-variables-in-classes)
    u8 single_flags = 0;   // NOLINT(*-non-private-member-variables-in-classes)
    bool udp = false;      // NOLINT(*-non-private-member-variables-in-classes)

private:
    std::vector<Flow> const& flows_;
    usize max_segments_;
};

// One random interleaving, its checks inline so a failure shows its state.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
void run_case(std::mt19937& rng, bool udp, usize max_segments, usize& merged_total)
{
    std::uniform_int_distribution<unsigned> r(0, 1U << 30U);
    usize const nflows = 1 + (r(rng) % 40);
    std::vector<Flow> flows(nflows);
    for (usize i = 0; i < nflows; ++i) {
        Flow& f = flows[i];
        f.family = r(rng) % 2 == 0 ? proto::IpFamily::v4 : proto::IpFamily::v6;
        f.l4 = (udp && r(rng) % 3 == 0) ? ip_proto::udp : ip_proto::tcp;
        for (auto& b : f.addrs) {
            b = static_cast<u8>(r(rng));
        }
        f.sport = static_cast<u16>(1000 + i);
        f.dport = 443;
        f.seq = r(rng);
        f.ack = r(rng);
        f.mss = static_cast<u16>(100 + (r(rng) % 1400));
        f.tcp_opts = r(rng) % 3 == 0 ? 12 : 0;
    }
    // Packets, each flow's in its own order.
    std::vector<std::vector<u8>> storage;
    std::vector<std::vector<Unit>> want(nflows);
    std::vector<std::pair<int, usize>> plan; // flow, index into storage
    usize const npk = 50 + (r(rng) % 600);
    for (usize n = 0; n < npk; ++n) {
        int const fi = static_cast<int>(r(rng) % nflows);
        Flow& f = flows[static_cast<usize>(fi)];
        unsigned const kind = r(rng) % 100;
        usize len = f.mss;
        u8 flags = tcp_flag::ack;
        u8 tos = 0;
        usize ip_opts = 0;
        u32 seq = f.seq;
        if (kind < 5) {
            len = 1 + (r(rng) % f.mss); // short
        } else if (kind < 9) {
            flags = tcp_flag::ack | tcp_flag::psh;
        } else if (kind < 11) {
            tos = 0x03; // ECN CE
        } else if (kind < 13) {
            seq += 1000; // gap
        } else if (kind < 15) {
            seq -= f.mss; // duplicate or reordered
        } else if (kind < 17) {
            len = 0; // pure ACK: not a candidate
        } else if (kind < 18) {
            flags = tcp_flag::ack | tcp_flag::fin;
        } else if (kind < 19 && f.family == proto::IpFamily::v4) {
            ip_opts = 4;
        }
        std::vector<u8> payload(len);
        for (auto& b : payload) {
            b = static_cast<u8>(r(rng));
        }
        std::vector<u8> opts(f.tcp_opts);
        for (usize j = 0; j < opts.size(); ++j) {
            opts[j] = static_cast<u8>(kind < 20 ? r(rng) : j); // options mostly equal
        }
        storage.push_back(build(f, payload, flags, tos, 64, opts, ip_opts, seq));
        f.seq = seq + static_cast<u32>(len);
        plan.emplace_back(fi, storage.size() - 1);
    }
    Recorder rec(flows, max_segments);
    rec.single_flags = static_cast<u8>(r(rng) % 2 == 0 ? 0 : vnet::data_valid);
    rec.udp = udp;
    Coalescer c({.udp = udp, .single_flags = rec.single_flags, .max_segments = max_segments});
    for (auto const& [fi, idx] : plan) {
        auto& p = storage[idx];
        auto const h = must(parse_inner(p));
        bool const whole =
            h.l4 == 0 || !Recorder::candidate_shape(p, h) || (h.l4 == ip_proto::udp && !udp);
        want[static_cast<usize>(fi)].push_back(unit_of(p, flows, whole));
        c.offer(p, h, rec);
        if (r(rng) % 50 == 0) {
            c.flush(rec);
        }
    }
    c.flush(rec);
    merged_total += rec.merged;

    std::vector<std::vector<Unit>> got(nflows);
    for (Unit const& u : rec.out) {
        ASSERT_GE(u.flow, 0) << "a write matched no flow (mixed flows?)";
        got[static_cast<usize>(u.flow)].push_back(u);
    }
    for (usize i = 0; i < nflows; ++i) {
        ASSERT_EQ(got[i].size(), want[i].size()) << "flow " << i;
        for (usize j = 0; j < want[i].size(); ++j) {
            ASSERT_EQ(got[i][j], want[i][j]) << "flow " << i << " unit " << j;
        }
    }
}

TEST(Coalescer, RandomInterleavingsKeepEveryFlowsStream)
{
    std::mt19937 rng(6); // NOLINT(cert-msc32-c,cert-msc51-cpp): reproducible
    usize merged = 0;
    for (int c = 0; c < 100; ++c) {
        run_case(rng, false, 64, merged);
        run_case(rng, true, 64, merged);
        run_case(rng, true, 1 + (rng() % 8), merged);
    }
    EXPECT_GT(merged, 1000U) << "the cases must actually merge";
}

TEST(Coalescer, MergesAFlowUpToTheLimits)
{
    Flow f;
    f.addrs.fill(7);
    f.sport = 1;
    f.dport = 2;
    f.mss = 1400;
    std::vector<std::vector<u8>> pk;
    pk.reserve(100);
    std::vector<u8> const payload(1400, 0x42);
    for (u32 i = 0; i < 100; ++i) {
        pk.push_back(build(f, payload, tcp_flag::ack, 0, 64, {}, 0, i * 1400));
    }
    std::vector<Flow> const flows{f};
    Recorder rec(flows, 64);
    Coalescer c({});
    for (auto& p : pk) {
        c.offer(p, must(parse_inner(p)), rec);
    }
    c.flush(rec);
    // 65,535 bytes hold 46 segments of 1,400 + 40 header bytes.
    EXPECT_EQ(rec.merged, 3U);
    EXPECT_EQ(c.coalesced_writes(), 3U);
    EXPECT_EQ(rec.out.size(), 100U);
}

TEST(Coalescer, AFullTableWritesItsOldestEntry)
{
    std::vector<Flow> flows(40);
    for (usize i = 0; i < flows.size(); ++i) {
        flows[i].addrs.fill(static_cast<u8>(i));
        flows[i].sport = static_cast<u16>(i);
        flows[i].mss = 500;
    }
    std::vector<std::vector<u8>> pk;
    std::vector<u8> const payload(500, 1);
    for (int round = 0; round < 3; ++round) {
        for (auto& f : flows) {
            pk.push_back(build(f, payload, tcp_flag::ack, 0, 64, {}, 0, f.seq));
            f.seq += 500;
        }
    }
    Recorder rec(flows, 64);
    Coalescer c({});
    for (auto& p : pk) {
        c.offer(p, must(parse_inner(p)), rec);
    }
    c.flush(rec);
    EXPECT_EQ(rec.out.size(), 120U);
}

} // namespace
} // namespace styx::io
