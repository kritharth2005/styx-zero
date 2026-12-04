#pragma once

// The TUN device (feature 2 §3.4, §8.1 step 7): one queue per worker,
// opened with IFF_MULTI_QUEUE, so the kernel spreads transmitted flows
// across workers and keeps each flow on one queue (Check K3, decision
// 0023). Plain I/O only (§9.2): one read or write per packet, no virtio
// header and no offloads until Feature 4.

#include "styx/core/types.hpp"
#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <sys/types.h>

#include <expected>
#include <span>
#include <string_view>

namespace styx::os {

// Longest interface name Linux accepts (IFNAMSIZ - 1).
inline constexpr usize max_interface_name = 15;

// Opens one queue of TUN device `name` (IFF_TUN | IFF_NO_PI, and
// IFF_MULTI_QUEUE when `multi_queue`), non-blocking. The first call creates
// the device unless it exists; each further call with the same name and
// flags attaches another queue.
[[nodiscard]] std::expected<Fd, Error> open_tun_queue(std::string_view name,
                                                      bool multi_queue) noexcept;

// Sets the MTU of interface `name` and brings it up.
[[nodiscard]] std::expected<void, Error> set_mtu_and_up(std::string_view name, u32 mtu) noexcept;

// Process ids, other than this process, that hold an open queue of TUN
// device `name`, found through /proc/<pid>/fdinfo ("iff:" lines). Processes
// whose /proc entries cannot be read are skipped. Writes at most out.size()
// ids and returns how many it found in all.
[[nodiscard]] usize tun_holders(std::string_view name, std::span<pid_t> out) noexcept;

// One packet in, one packet out (§9.2). read_packet returns 0 when none is
// waiting; write_packet returns false when the queue is full (EAGAIN).
[[nodiscard]] std::expected<usize, Error> read_packet(int fd, std::span<u8> buf) noexcept;
[[nodiscard]] std::expected<bool, Error> write_packet(int fd, std::span<u8 const> pkt) noexcept;

} // namespace styx::os
