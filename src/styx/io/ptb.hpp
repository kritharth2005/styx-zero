#pragma once

// Feature 6 §4.1: ICMP "packet too big" for an inner packet that does not
// fit E. Pure; the caller writes the result to its TUN queue.

#include "styx/core/types.hpp"

#include <span>

namespace styx::io {

// IPv4 quotes up to 576 bytes in all, IPv6 up to 1280 (§4.1).
inline constexpr usize ptb_max_v4 = 576;
inline constexpr usize ptb_max_v6 = 1280;

// Writes into `out` the PTB answering `pkt` (an inner IP packet, as read
// from the TUN) with MTU `e`; returns its length, or 0 when none may be
// sent: an ICMP error, a non-first fragment (any IPv6 fragment), a
// multicast, broadcast or unspecified address, or a packet that fails its
// validator.
[[nodiscard]] usize build_ptb(std::span<u8 const> pkt, u16 e, std::span<u8> out) noexcept;

} // namespace styx::io
