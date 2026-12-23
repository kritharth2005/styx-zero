#pragma once

// systemd's notification protocol, written here instead of linking
// libsystemd (feature 2 §8.3; docs/ENGINEERING.md, "Allowed for feature 2"). One
// datagram to the AF_UNIX socket named by $NOTIFY_SOCKET.

#include "styx/os/error.hpp"

#include <expected>
#include <string_view>

namespace styx::os {

// $NOTIFY_SOCKET, or an empty view when the engine was not started by
// systemd with Type=notify. Read once; the returned view points into the
// environment.
[[nodiscard]] std::string_view notify_socket_from_env() noexcept;

// Sends `message` (for example "READY=1") as one datagram to `socket`: a
// filesystem path, or an abstract socket name written with a leading '@'.
// A socket path too long for sockaddr_un is {"sd_notify", ENAMETOOLONG}.
[[nodiscard]] std::expected<void, Error> sd_notify(std::string_view socket,
                                                   std::string_view message) noexcept;

} // namespace styx::os
