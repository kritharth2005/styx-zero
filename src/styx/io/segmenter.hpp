#pragma once

// Feature 4 §3.1 and §3.2: splits a super-packet read from the TUN device
// (one virtio-net header and one IP packet of up to 64 KiB) into the inner
// packets of the datagrams that carry it, each written ready to encrypt:
// room for the 16-byte data header in front, the inner packet with its
// rewritten headers and finished checksums, pad16 zeros up to the tunnel
// MTU, and room for the 16-byte tag behind. Consecutive segments sit at a
// fixed stride, so the output is one UDP_SEGMENT message. The payload of
// each segment is copied and checksummed in one pass (§5).
//
// Pure: no system call, no allocation. The caller reserves counters for
// segment_count() segments once, writes the data headers and encrypts.

#include "styx/core/types.hpp"
#include "styx/io/csum.hpp"
#include "styx/io/headers.hpp"

#include <expected>
#include <span>

namespace styx::io {

struct SegmentLayout {
    usize head_room = 16; // the data header (type, receiver index, counter)
    usize tail_room = 16; // the AEAD tag
    usize mtu = 1420;     // NOLINT(readability-magic-numbers): WireGuard's default tunnel MTU
    // pad16 pads to min(ALIGN(len, 16), mtu) (Feature 1 §1.5)
};

enum class SegmentError : u8 {
    bad_header,      // the vnet header disagrees with the packet (count as vnet_bad)
    not_segmentable, // GSO asked for a packet with no TCP/UDP header (inner_bad)
    out_too_small,   // `out` cannot hold even one more segment
};

// One segment written to `out`.
struct Segment {
    usize offset = 0;    // of its head room in `out`
    usize inner_len = 0; // the inner IP packet, before padding
    usize padded_len = 0;
};

// What segment() learned about the super-packet; the same for every call
// on it.
struct SuperPacket {
    InnerHeaders inner;
    usize count = 0; // segments in all
};

// Checks the vnet header against the packet and counts the segments.
[[nodiscard]] std::expected<SuperPacket, SegmentError>
plan_segments(VnetHdr const& vh, std::span<u8 const> packet) noexcept;

// Writes segments `first`, `first` + 1, ... of `sp` to `out`, at most
// segs.size() of them and as many as fit, and returns how many. Every
// segment but the super-packet's last has the same padded length, so the
// stride between them is head_room + padded_len + tail_room. Output
// chunking (§3.1) is the caller calling again with `first` advanced and a
// fresh buffer.
[[nodiscard]] std::expected<usize, SegmentError>
segment(CsumKernels const& k, VnetHdr const& vh, SuperPacket const& sp, std::span<u8 const> packet,
        SegmentLayout const& layout, usize first, std::span<u8> out,
        std::span<Segment> segs) noexcept;

// pad16's padded length for an inner packet of `len` bytes.
// NOLINTBEGIN(bugprone-easily-swappable-parameters): named at every call
[[nodiscard]] constexpr usize padded_length(usize len, usize mtu) noexcept
// NOLINTEND(bugprone-easily-swappable-parameters)
{
    constexpr usize block = 16;
    usize const aligned = (len + block - 1) / block * block;
    usize const capped = aligned < mtu ? aligned : mtu;
    return capped > len ? capped : len;
}

} // namespace styx::io
