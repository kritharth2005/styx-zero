// Feature 4 §11: the segmenter and the coalescer match the Python reference
// model (tools/io-model/iomodel.py) byte for byte, on the vectors in
// tests/vectors/io/. Also the round trip: segmenting a super-packet and
// coalescing its segments gives back the super-packet and its vnet header.

#include "must.hpp"
#include "styx/core/types.hpp"
#include "styx/io/coalescer.hpp"
#include "styx/io/csum.hpp"
#include "styx/io/headers.hpp"
#include "styx/io/segmenter.hpp"

#include <io_coalesce.hpp>
#include <io_segment.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace styx::io {
namespace {

using test::must;

namespace sv = styx::vectors::io_segment;
namespace cv = styx::vectors::io_coalesce;

std::vector<u8> hex(std::string_view s)
{
    auto nibble = [](char c) -> u8 {
        if (c >= '0' && c <= '9') {
            return static_cast<u8>(c - '0');
        }
        if (c >= 'a' && c <= 'f') {
            return static_cast<u8>(c - 'a' + 10);
        }
        throw std::invalid_argument("bad hex digit");
    };
    std::vector<u8> out(s.size() / 2);
    for (usize i = 0; i < out.size(); ++i) {
        out[i] = static_cast<u8>((nibble(s[2 * i]) << 4U) | nibble(s[(2 * i) + 1]));
    }
    return out;
}

std::vector<CsumKernels> kernels()
{
    std::vector<CsumKernels> k{csum_scalar()};
    if (csum_avx2().partial != nullptr) {
        k.push_back(csum_avx2());
    }
    return k;
}

std::string_view error_name(SegmentError e)
{
    switch (e) {
    case SegmentError::bad_header:
        return "bad_header";
    case SegmentError::not_segmentable:
        return "not_segmentable";
    case SegmentError::out_too_small:
        return "out_too_small";
    }
    return "?";
}

// Segments a whole TUN read, `per_call` segments per call (output
// chunking), and returns the inner packets, or the error's name.
struct Segmented {
    std::string error;
    std::vector<std::vector<u8>> inner;
    std::vector<usize> padded;
};

// NOLINTBEGIN(bugprone-easily-swappable-parameters)
Segmented run_segmenter(CsumKernels const& k, std::span<u8 const> vnet_bytes,
                        std::span<u8 const> packet, usize mtu, usize per_call)
// NOLINTEND(bugprone-easily-swappable-parameters)
{
    Segmented r;
    auto const vh = parse_vnet_hdr(vnet_bytes.first<vnet::size>(), packet.size());
    if (!vh) {
        r.error = "vnet_bad";
        return r;
    }
    auto const sp = plan_segments(*vh, packet);
    if (!sp) {
        r.error = error_name(sp.error());
        return r;
    }
    SegmentLayout const layout{.mtu = mtu};
    std::vector<Segment> segs(per_call);
    for (usize first = 0; first < sp->count;) {
        std::vector<u8> out(per_call * (32 + 65536), u8{0xAA});
        auto const n = segment(k, *vh, *sp, packet, layout, first, out, segs);
        if (!n) {
            r.error = error_name(n.error());
            return r;
        }
        for (usize i = 0; i < *n; ++i) {
            Segment const& s = segs[i];
            auto const at = out.begin() + static_cast<std::ptrdiff_t>(s.offset + layout.head_room);
            r.inner.emplace_back(at, at + static_cast<std::ptrdiff_t>(s.inner_len));
            r.padded.push_back(s.padded_len);
            EXPECT_TRUE(std::all_of(at + static_cast<std::ptrdiff_t>(s.inner_len),
                                    at + static_cast<std::ptrdiff_t>(s.padded_len),
                                    [](u8 b) { return b == 0; }))
                << "padding not zero";
        }
        first += *n;
    }
    return r;
}

TEST(IoVectors, SegmenterMatchesModel)
{
    for (auto const& k : kernels()) {
        for (auto const& c : sv::cases) {
            SCOPED_TRACE(std::string(c.name) + " / " + k.name);
            auto const vnet_bytes = hex(c.vnet);
            auto const packet = hex(c.packet);
            for (usize const per_call : {usize{64}, usize{1}, usize{3}}) {
                Segmented const r = run_segmenter(k, vnet_bytes, packet, c.mtu, per_call);
                EXPECT_EQ(r.error, c.error);
                ASSERT_EQ(r.inner.size(), c.count);
                for (usize i = 0; i < c.count; ++i) {
                    sv::Out const& want = sv::outputs.at(c.first + i);
                    EXPECT_EQ(r.inner[i], hex(want.inner)) << "segment " << i;
                    EXPECT_EQ(r.padded[i], want.padded_len) << "segment " << i;
                }
            }
        }
    }
}

class Recorder final : public CoalescerSink {
public:
    void write(VnetHdr const& vh, std::span<std::span<u8 const> const> pieces) noexcept override
    {
        std::array<u8, vnet::size> b{};
        write_vnet_hdr(b, vh);
        std::vector<u8> p;
        for (auto piece : pieces) {
            p.insert(p.end(), piece.begin(), piece.end());
        }
        writes.emplace_back(std::vector<u8>(b.begin(), b.end()), std::move(p));
    }
    std::vector<std::pair<std::vector<u8>, std::vector<u8>>> writes;
};

TEST(IoVectors, CoalescerMatchesModel)
{
    for (auto const& c : cv::cases) {
        SCOPED_TRACE(c.name);
        Coalescer co(CoalescerConfig{.udp = c.udp,
                                     .single_flags = static_cast<u8>(c.single_flags),
                                     .max_bytes = c.max_bytes,
                                     .max_segments = c.max_segments});
        std::vector<std::vector<u8>> inputs;
        inputs.reserve(c.inputs);
        for (usize i = 0; i < c.inputs; ++i) {
            inputs.push_back(hex(cv::inputs.at(c.first_input + i)));
        }
        Recorder rec;
        for (auto& p : inputs) {
            auto const h = must(parse_inner(p));
            co.offer(p, h, rec);
        }
        co.flush(rec);
        ASSERT_EQ(rec.writes.size(), c.writes);
        for (usize i = 0; i < c.writes; ++i) {
            cv::Write const& want = cv::writes.at(c.first_write + i);
            EXPECT_EQ(rec.writes[i].first, hex(want.vnet)) << "write " << i;
            EXPECT_EQ(rec.writes[i].second, hex(want.packet)) << "write " << i;
        }
    }
}

TEST(IoVectors, SegmentThenCoalesceRoundTrips)
{
    constexpr std::array<std::string_view, 6> names = {
        "tcp4_id_and_seq_wrap", "tcp6_timestamps",   "tcp4_small_mss_odd_tail",
        "udp4_three_segments",  "udp6_two_segments", "udp4_zero_checksum_written_ffff"};
    for (auto const& c : sv::cases) {
        if (std::ranges::find(names, c.name) == names.end()) {
            continue;
        }
        SCOPED_TRACE(c.name);
        auto const vnet_bytes = hex(c.vnet);
        auto const packet = hex(c.packet);
        Segmented r = run_segmenter(csum_scalar(), vnet_bytes, packet, c.mtu, 64);
        ASSERT_TRUE(r.error.empty());
        Coalescer co(CoalescerConfig{.udp = true});
        Recorder rec;
        for (auto& p : r.inner) {
            auto const h = must(parse_inner(p));
            co.offer(p, h, rec);
        }
        co.flush(rec);
        ASSERT_EQ(rec.writes.size(), 1U);
        EXPECT_EQ(rec.writes[0].first, vnet_bytes);
        EXPECT_EQ(rec.writes[0].second, packet);
    }
}

} // namespace
} // namespace styx::io
