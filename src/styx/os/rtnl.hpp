#pragma once

// Feature 4 §8.3: one rtnetlink socket for the control thread's TUN link reads.

#include "styx/core/types.hpp"
#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <netinet/in.h>

#include <expected>
#include <span>
#include <string_view>

namespace styx::os {

[[nodiscard]] std::expected<Fd, Error> open_rtnl() noexcept;

// The interface's index, or 0 if there is none.
[[nodiscard]] u32 interface_index(std::string_view name) noexcept;

// Sends RTM_GETLINK for `ifindex` and receives the reply into `buf`, without
// blocking (the kernel queues a single-link reply before send returns).
[[nodiscard]] std::expected<std::span<u8 const>, Error> get_link(int fd, u32 ifindex,
                                                                 std::span<u8> buf) noexcept;

// Decision 0067: RTM_GETROUTE with RTM_F_FIB_MATCH for `dst` (an IPv6 or
// v4-mapped address), with `mark` as RTA_MARK (0 is no mark); the reply into
// `buf`, without blocking.
[[nodiscard]] std::expected<std::span<u8 const>, Error>
get_route(int fd, in6_addr const& dst, u32 mark, std::span<u8> buf) noexcept;

} // namespace styx::os
