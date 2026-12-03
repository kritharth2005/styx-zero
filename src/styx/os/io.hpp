#pragma once

// Plain writes, for the engine's log lines on stderr.

#include "styx/os/error.hpp"

#include <expected>
#include <span>

namespace styx::os {

// Writes all of `bytes` to `fd`, retrying short writes and EINTR.
[[nodiscard]] std::expected<void, Error> write_all(int fd, std::span<char const> bytes) noexcept;

} // namespace styx::os
