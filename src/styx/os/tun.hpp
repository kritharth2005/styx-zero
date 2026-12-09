#pragma once

// The TUN device (feature 2 §3.4, §8.1 step 7): one queue per worker,
// opened with IFF_MULTI_QUEUE, so the kernel spreads transmitted flows
// across workers and keeps each flow on one queue (Check K3, decision
// 0023). Feature 4 §2.1 adds the virtio-net header and offloads: with
// `vnet_hdr`, every read and write starts with the 10-byte header and one
// read can return a TCP or UDP super-packet of up to 64 KiB.

#include "styx/core/types.hpp"
#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <sys/types.h>
#include <sys/uio.h>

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
// With `vnet_hdr`, IFF_VNET_HDR too (every queue of one device must agree).
[[nodiscard]] std::expected<Fd, Error> open_tun_queue(std::string_view name, bool multi_queue,
                                                      bool vnet_hdr = false) noexcept;

// Feature 4 §2.1 and decision 0038 (D2): the 10-byte virtio-net header,
// little-endian (TUNSETVNETHDRSZ, TUNSETVNETLE), on a queue opened with
// vnet_hdr.
[[nodiscard]] std::expected<void, Error> set_tun_vnet_header(int fd) noexcept;

// TUNSETOFFLOAD flags (linux/if_tun.h), as the engine reports them.
namespace tun_offload {
inline constexpr u32 csum = 0x01;
inline constexpr u32 tso4 = 0x02;
inline constexpr u32 tso6 = 0x04;
inline constexpr u32 uso4 = 0x20;
inline constexpr u32 uso6 = 0x40;
} // namespace tun_offload

// §2.1's order: CSUM | TSO4 | TSO6 | USO4 | USO6, then without the two USO
// flags (the kernel takes them only as a pair, D2a), then 0. Returns the
// flags in effect. With `want` false it sets 0 (Offload = off). An error
// only when even 0 is refused.
[[nodiscard]] std::expected<u32, Error> set_tun_offloads(int fd, bool want) noexcept;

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

// Feature 4: one packet read scattered over `iov` (readv), 0 when none is
// waiting.
[[nodiscard]] std::expected<usize, Error> read_packetv(int fd, std::span<iovec const> iov) noexcept;

// Feature 4 §4.2: one packet written from `iov` (writev); false when the
// queue is full (EAGAIN).
[[nodiscard]] std::expected<bool, Error> write_packetv(int fd, std::span<iovec const> iov) noexcept;

} // namespace styx::os
