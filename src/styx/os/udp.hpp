#pragma once

// The workers' UDP sockets (feature 2 §3.1, §6): one per worker, all bound
// to the listen port in one SO_REUSEPORT group, and the batched receive and
// send calls of the interim plain I/O (§9.2; Feature 4 replaces them).
//
// Dual-stack: AF_INET6 with IPV6_V6ONLY off, so one socket serves IPv4 and
// IPv6 peers. An IPv4 address appears as an IPv4-mapped IPv6 address
// (::ffff:a.b.c.d), and the same form sends to it.

#include "styx/core/types.hpp"
#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <netinet/in.h>
#include <sys/socket.h>

#include <expected>
#include <span>

namespace styx::os {

struct UdpOptions {
    u16 port = 0;
    // SO_RCVBUF and SO_SNDBUF request (the kernel doubles and caps them at
    // net.core.rmem_max / wmem_max); 0 leaves the defaults.
    int buffer_bytes = 0;
    u32 fwmark = 0; // SO_MARK; 0 sets nothing
};

// A non-blocking dual-stack UDP socket with SO_REUSEPORT, bound to
// [::]:port. Sockets bound in turn to one port join the group in that
// order (Check K1, decision 0022).
[[nodiscard]] std::expected<Fd, Error> open_udp_reuseport(UdpOptions const& opts) noexcept;

// recvmmsg(2), non-blocking. Returns how many messages arrived; 0 when
// none was waiting.
[[nodiscard]] std::expected<usize, Error> recv_batch(int fd, std::span<mmsghdr> msgs) noexcept;

// sendmmsg(2), non-blocking. Returns how many messages were sent, from
// the front; 0 when the socket's buffer is full (EAGAIN). A failure for
// the first message is an error naming its errno, which the caller counts
// as a drop of that message.
[[nodiscard]] std::expected<usize, Error> send_batch(int fd, std::span<mmsghdr> msgs) noexcept;

// sendto(2) of one datagram, non-blocking: true if it was sent. The
// handshake and control threads send their rare messages this way, through
// a worker's socket (decision 0024).
[[nodiscard]] bool send_one(int fd, std::span<u8 const> bytes, sockaddr_in6 const& to) noexcept;

// The kernel's count of datagrams it dropped on this socket: those that
// found the receive buffer full, and the socket's other receive drops
// (SO_MEMINFO, SK_MEMINFO_DROPS; Linux 4.12+). Nothing the engine reads
// sees these packets, so its own counters cannot (decision 0028). The
// kernel keeps 32 bits, which wrap; callers take differences mod 2^32.
// One getsockopt; for the control thread's stats poll, not the data path.
[[nodiscard]] std::expected<u32, Error> socket_drops(int fd) noexcept;

// The address in IPv4-mapped form for an IPv4 address, unchanged for an
// IPv6 one.
[[nodiscard]] sockaddr_in6 mapped(sockaddr_in const& v4) noexcept;

} // namespace styx::os
