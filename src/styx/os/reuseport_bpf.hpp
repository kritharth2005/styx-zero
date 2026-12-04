#pragma once

// Receive steering by receiver index (feature 2 §3.2): a classic BPF
// program on the workers' SO_REUSEPORT group that sends each data message
// to worker (receiver_index & 0xff) % W, the owner of the peer whose
// keypair carries that index (§3.3). Everything else (handshake messages,
// cookie replies, garbage) gets an out-of-range answer, so the kernel picks
// a socket by its own 4-tuple hash. Check K1 (decision 0022) confirmed on
// the target kernels that the program sees the UDP payload at offset 0,
// that an out-of-range answer falls back to the hash, and that a socket's
// index is its bind order.

#include "styx/core/types.hpp"
#include "styx/os/error.hpp"

#include <linux/filter.h>

#include <array>
#include <expected>
#include <span>

namespace styx::os {

inline constexpr usize steering_program_size = 6;

// The §3.2 program for a group of `workers` sockets (1 to 64):
//   ld  [0]                       header word, big-endian
//   jeq #0x04000000, data, other  type 4 with zero reserved bytes
//   data:  ldb [4]                low byte of receiver_index (little-endian)
//          mod #W
//          ret a
//   other: ret #0xffffffff
// A datagram too short for a load ends the program with 0 (socket 0).
[[nodiscard]] std::array<sock_filter, steering_program_size> steering_program(u32 workers) noexcept;

// Attaches `program` to the reuseport group of `fd` (SO_ATTACH_REUSEPORT_CBPF).
// Call it after every socket of the group is bound.
[[nodiscard]] std::expected<void, Error>
attach_reuseport_cbpf(int fd, std::span<sock_filter const> program) noexcept;

} // namespace styx::os
