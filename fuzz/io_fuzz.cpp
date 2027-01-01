// Feature 4 §11.3: fuzz targets (STYX_FUZZ_IO): 0 vnet header, 1 IPv4,
// 2 TCP, 3 UDP, 4 segmenter, 5 coalescer, 6 link reply, 7 run parse (Feature 5
// M1b). Each checks an oracle.

#include "styx/core/types.hpp"
#include "styx/io/coalescer.hpp" // IWYU pragma: keep (some variants)
#include "styx/io/csum.hpp"      // IWYU pragma: keep (some variants)
#include "styx/io/headers.hpp"
#include "styx/io/segmenter.hpp" // IWYU pragma: keep (some variants)
#include "styx/proto/messages.hpp"

#include <algorithm> // IWYU pragma: keep (some variants)
#include <array>     // IWYU pragma: keep (some variants)
#include <cstddef>
#include <cstdint>
#include <map> // IWYU pragma: keep (some variants)
#include <optional>
#include <span>
#include <vector>

namespace {

using namespace styx;
using namespace styx::io;

[[maybe_unused]] constexpr u32 low16 = 0xFFFFU;
[[maybe_unused]] constexpr usize out_cap = 70000; // one 64 KiB packet's segments with room
[[maybe_unused]] constexpr usize max_packets = 200;

void check(bool ok)
{
    if (!ok) {
        __builtin_trap();
    }
}

// The value of an optional the oracle requires.
template <typename T>
[[maybe_unused]] T must(std::optional<T> const& o)
{
    if (!o) {
        __builtin_trap();
    }
    return *o;
}

[[maybe_unused]] usize be16(std::span<u8 const> b, usize at)
{
    return (usize{b[at]} << 8U) | b[at + 1];
}

[[maybe_unused]] usize le16(std::span<u8 const> b, usize at)
{
    return usize{b[at]} | (usize{b[at + 1]} << 8U);
}

// The ones' complement sum of big-endian words over the concatenation.
[[maybe_unused]] u32 ones_sum(std::span<u8 const> a, std::span<u8 const> b = {})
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
        sum = (sum & low16) + (sum >> 16U);
    }
    return static_cast<u32>(sum);
}

// A receiver's transport checksum check over an inner packet.
[[maybe_unused]] bool transport_verifies(std::span<u8 const> p, InnerHeaders const& h)
{
    usize const l4_len = h.total_len - h.ip_header_len;
    std::vector<u8> pseudo;
    if (h.family == proto::IpFamily::v4) {
        auto const a = p.subspan(off::ipv4_source, 8);
        pseudo.assign(a.begin(), a.end());
        pseudo.insert(pseudo.end(),
                      {0, h.l4, static_cast<u8>(l4_len >> 8U), static_cast<u8>(l4_len)});
    } else {
        auto const a = p.subspan(off::ipv6_source, 32);
        pseudo.assign(a.begin(), a.end());
        pseudo.insert(pseudo.end(), {0, 0, static_cast<u8>(l4_len >> 8U), static_cast<u8>(l4_len),
                                     0, 0, 0, h.l4});
    }
    // The pseudo-header is 12 or 40 bytes, so the segment's words stay aligned.
    return ones_sum(pseudo, p.subspan(h.ip_header_len, l4_len)) == low16;
}

#if STYX_FUZZ_IO == 4
// Segmenter (§3.2).
void fuzz_segment(std::span<u8 const> in)
{
    if (in.size() < vnet::size + 1) {
        return;
    }
    usize const mtu = 1280 + ((usize{in[0]} * 8U) % 7800);
    auto const packet = in.subspan(vnet::size + 1);
    auto const vh = parse_vnet_hdr(in.subspan(1).first<vnet::size>(), packet.size());
    if (!vh) {
        return;
    }
    auto const sp = plan_segments(*vh, packet);
    if (!sp) {
        return;
    }
    check(sp->count >= 1);
    SegmentLayout const layout{.mtu = mtu};
    static std::vector<u8> out_a(out_cap);
    static std::vector<u8> out_b(out_cap);
    std::array<Segment, 4> segs_a{};
    std::array<Segment, 4> segs_b{};
    CsumKernels const scalar = csum_scalar();
    CsumKernels const avx2 = csum_avx2().partial != nullptr ? csum_avx2() : scalar;
    usize done = 0;
    for (usize first = 0; first < sp->count; first += 4) {
        auto const na = segment(scalar, *vh, *sp, packet, layout, first, out_a, segs_a);
        auto const nb = segment(avx2, *vh, *sp, packet, layout, first, out_b, segs_b);
        check(na.has_value() && nb.has_value() && *na == *nb && *na > 0);
        for (usize i = 0; i < *na; ++i) {
            Segment const& s = segs_a.at(i);
            check(s.offset == segs_b.at(i).offset && s.inner_len == segs_b.at(i).inner_len);
            auto const a =
                std::span<u8 const>(out_a).subspan(s.offset + layout.head_room, s.padded_len);
            auto const b =
                std::span<u8 const>(out_b).subspan(s.offset + layout.head_room, s.padded_len);
            check(std::ranges::equal(a, b));
            check(s.padded_len == padded_length(s.inner_len, mtu));
            check(std::ranges::all_of(a.subspan(s.inner_len), [](u8 x) { return x == 0; }));
            auto const inner = a.first(s.inner_len);
            if (vh->gso_type == vnet::gso_none) {
                check(s.inner_len == packet.size());
                continue;
            }
            auto const h = must(parse_inner(inner));
            check(h.l4 == sp->inner.l4 && h.total_len == s.inner_len);
            if (h.family == proto::IpFamily::v4) {
                check(ones_sum(inner.first(h.ip_header_len)) == low16);
            }
            check(transport_verifies(inner, h));
            usize const at = sp->inner.payload_offset() + ((first + i) * vh->gso_size);
            check(std::ranges::equal(inner.subspan(h.payload_offset()),
                                     packet.subspan(at, h.payload_len())));
            ++done;
        }
    }
    check(vh->gso_type == vnet::gso_none || done == sp->count);
}
#endif

#if STYX_FUZZ_IO == 5
// Coalescer (§6). The oracle is inline so a trap shows its state.
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
void fuzz_coalesce(std::span<u8 const> in)
{
    if (in.size() < 2) {
        return;
    }
    CoalescerConfig const cfg{.udp = (in[0] & 1U) != 0,
                              .max_bytes = 1000 + ((usize{in[1]} * 300U) % 64536),
                              .max_segments = 1 + ((usize{in[0]} >> 2U) % 64)};
    // Packets: [flush?|len_hi][len_lo][bytes]; bit 7 of the first byte
    // flushes before offering.
    std::vector<std::vector<u8>> packets;
    std::vector<bool> flush_before;
    for (usize pos = 2; pos + 2 <= in.size() && packets.size() < max_packets;) {
        usize const len =
            std::min(((usize{in[pos]} & 0x7FU) << 8U) | in[pos + 1], in.size() - pos - 2);
        flush_before.push_back((in[pos] & 0x80U) != 0);
        auto const p = in.subspan(pos + 2, len);
        packets.emplace_back(p.begin(), p.end());
        pos += 2 + len;
    }

    using FlowKey = std::vector<u8>;
    auto key_of = [](std::span<u8 const> p, InnerHeaders const& h) {
        if (h.l4 == 0) {
            return FlowKey{};
        }
        FlowKey k{static_cast<u8>(h.family), h.l4};
        auto const a = h.family == proto::IpFamily::v4 ? p.subspan(off::ipv4_source, 8)
                                                       : p.subspan(off::ipv6_source, 32);
        k.insert(k.end(), a.begin(), a.end());
        auto const ports = p.subspan(h.l4_offset(), 4);
        k.insert(k.end(), ports.begin(), ports.end());
        return k;
    };
    auto payload_of = [](std::span<u8 const> p, InnerHeaders const& h) {
        return h.l4 == 0
                   ? std::vector<u8>(p.begin(), p.end())
                   : std::vector<u8>(p.begin() + static_cast<std::ptrdiff_t>(h.payload_offset()),
                                     p.end());
    };
    std::map<FlowKey, std::vector<std::vector<u8>>> want;
    std::map<FlowKey, std::vector<std::vector<u8>>> got;

    class Sink final : public CoalescerSink {
    public:
        Sink(CoalescerConfig const& c, decltype(got)& g, decltype(key_of)& k,
             decltype(payload_of)& pl)
            : cfg_(c)
            , got_(g)
            , key_(k)
            , payload_(pl)
        {
        }
        void write(VnetHdr const& vh, std::span<std::span<u8 const> const> pieces) noexcept override
        {
            std::vector<u8> p;
            for (auto piece : pieces) {
                p.insert(p.end(), piece.begin(), piece.end());
            }
            if (vh.gso_type == vnet::gso_none) {
                check(pieces.size() == 1 && vh.flags == cfg_.single_flags);
                auto const h = must(parse_inner(p));
                got_[key_(p, h)].push_back(payload_(p, h));
                return;
            }
            check(pieces.size() >= 2 && pieces.size() <= cfg_.max_segments);
            check(p.size() <= cfg_.max_bytes && vh.flags == vnet::needs_csum);
            auto const h = must(parse_inner(p));
            check(h.total_len == p.size() && h.l4 != 0);
            if (h.family == proto::IpFamily::v4) {
                check(ones_sum(std::span<u8 const>(p).first(h.ip_header_len)) == low16);
            }
            auto const sp = plan_segments(vh, p);
            check(sp.has_value() && sp->count == pieces.size());
            std::vector<u8> out(out_cap);
            std::array<Segment, 64> segs{};
            auto const n = segment(csum_scalar(), vh, *sp, p, SegmentLayout{.mtu = max_ip_len}, 0,
                                   out, std::span(segs).first(sp->count));
            check(n.has_value() && *n == sp->count);
            for (usize i = 0; i < *n; ++i) {
                auto const s =
                    std::span<u8 const>(out).subspan(segs.at(i).offset + 16, segs.at(i).inner_len);
                auto const sh = must(parse_inner(s));
                got_[key_(s, sh)].push_back(payload_(s, sh));
            }
        }

    private:
        CoalescerConfig const& cfg_;
        decltype(got)& got_;
        decltype(key_of)& key_;
        decltype(payload_of)& payload_;
    };

    Coalescer co(cfg);
    Sink sink(cfg, got, key_of, payload_of);
    for (usize i = 0; i < packets.size(); ++i) {
        auto const h = parse_inner(packets[i]);
        if (!h) {
            continue;
        }
        packets[i].resize(h->total_len); // exactly its IP length
        if (flush_before[i]) {
            co.flush(sink);
        }
        want[key_of(packets[i], *h)].push_back(payload_of(packets[i], *h));
        co.offer(packets[i], *h, sink);
    }
    co.flush(sink);
    check(want == got);
}
#endif

} // namespace

extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size)
{
    std::span<u8 const> const in{data, size};

#if STYX_FUZZ_IO == 0 // vnet header (§2.1)
    if (size < vnet::size) {
        return 0;
    }
    // The packet length comes from the next two bytes, so it is small enough
    // to interact with csum_start and csum_offset.
    usize const packet_len = size >= vnet::size + 2 ? le16(in, vnet::size) : 0;
    auto const v = parse_vnet_hdr(in.first<vnet::size>(), packet_len);
    u8 const flags = in[0];
    u8 const gso = in[1];
    usize const gso_size = le16(in, 4);
    usize const cs = le16(in, 6);
    usize const co = le16(in, 8);
    bool const ok = flags <= 2 && (gso == 0 || gso == 1 || gso == 4 || gso == 5) &&
                    (gso == 0 || (flags == 1 && gso_size > 0)) &&
                    (flags != 1 || ((co == 6 || co == 16) && cs + co + 2 <= packet_len));
    check(v.has_value() == ok);
    if (v) {
        check(v->flags == flags && v->gso_type == gso && v->hdr_len == le16(in, 2) &&
              v->gso_size == gso_size && v->csum_start == cs && v->csum_offset == co);
        std::array<u8, vnet::size> out{};
        write_vnet_hdr(out, *v);
        check(std::ranges::equal(out, in.first<vnet::size>()));
    }
#elif STYX_FUZZ_IO == 1 // inner IPv4 header (§7)
    usize const ihl = size > 0 ? (in[0] & 0x0FU) * 4U : 0;
    bool const ok = size >= ipv4_min_header && (in[0] >> 4U) == 4 && ihl >= ipv4_min_header &&
                    ihl <= size && be16(in, off::ipv4_total_length) <= size &&
                    be16(in, off::ipv4_total_length) >= ihl;
    check(proto::check_inner_ipv4_header(in) == ok);
    auto const h = parse_inner(in);
    if ((size > 0 && (in[0] >> 4U) == 4) && size <= max_ip_len) {
        check(h.has_value() == ok);
    }
    if (h && h->family == proto::IpFamily::v4) {
        check(h->ip_header_len == ihl && h->total_len == be16(in, off::ipv4_total_length));
        check(h->payload_offset() <= h->total_len);
        bool const frag = (be16(in, off::ipv4_flags_fragment) & 0x3FFFU) != 0;
        check(h->fragment == frag && (!frag || h->l4 == 0));
    }
#elif STYX_FUZZ_IO == 2 // inner TCP (§7)
    usize const doff = size > 12 ? (in[12] >> 4U) * 4U : 0;
    bool const ok = size >= tcp_min_header && doff >= tcp_min_header && doff <= size;
    check(proto::check_inner_tcp(in) == ok);
#elif STYX_FUZZ_IO == 3 // inner UDP (§7)
    bool const ok = size >= udp_header && be16(in, off::udp_length) >= udp_header &&
                    be16(in, off::udp_length) <= size;
    check(proto::check_inner_udp(in) == ok);
#elif STYX_FUZZ_IO == 4
    fuzz_segment(in);
#elif STYX_FUZZ_IO == 5
    fuzz_coalesce(in);
#elif STYX_FUZZ_IO == 6 // §8.3: only a whole RTM_NEWLINK message is accepted
    if (proto::parse_link_reply(in)) {
        check(size >= 32 && le16(in, 0) + (le16(in, 2) << 16U) == size && le16(in, 4) == 16);
    }
#elif STYX_FUZZ_IO == 7 // a run's later packet: parse_in_run accepts exactly when it may
    if (size < 2) {
        return 0;
    }
    usize const n0 = std::min<usize>(size - 2, in[0] | (usize{in[1]} << 8U));
    auto const p0 = in.subspan(2, n0);
    auto const p1 = in.subspan(2 + n0);
    auto const h0 = parse_inner(p0);
    if (!h0) {
        return 0;
    }
    InnerRun const run = run_of(p0, *h0);
    auto const got = parse_in_run(p1, run);
    auto const want = parse_inner(p1);
    bool const may = run.doff != 0 && want && want->total_len == p1.size() &&
                     want->family == h0->family && want->l4 == ip_proto::tcp && !want->fragment &&
                     want->ip_header_len == h0->ip_header_len &&
                     p1[want->l4_offset() + 12] == run.doff &&
                     (want->family != proto::IpFamily::v4 || p1[0] == run.vihl);
    check(got.has_value() == may);
    if (got && want) { // got implies want (checked above)
        check(got->family == want->family && got->ip_header_len == want->ip_header_len &&
              got->l4 == want->l4 && got->l4_header_len == want->l4_header_len &&
              got->total_len == want->total_len && got->fragment == want->fragment);
    }
#else
#error "STYX_FUZZ_IO must select a target"
#endif
    return 0;
}
