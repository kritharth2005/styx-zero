#pragma once

// The engine's single-instance lock (feature 2 §8.1 step 3).

#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <expected>

namespace styx::os {

// Creates `dir` with mode 0700 if it does not exist. An existing directory
// is left as it is (idempotent: every start runs this).
[[nodiscard]] std::expected<void, Error> ensure_directory(char const* dir) noexcept;

// Opens (creating, mode 0600) `path` and takes an exclusive, non-blocking
// flock(2) on it. The lock lives as long as the returned Fd, and the kernel
// drops it when the process dies however it dies, so a crash never leaves
// a stale lock. If another open file description holds it, the error is
// {"flock", EWOULDBLOCK}.
[[nodiscard]] std::expected<Fd, Error> lock_exclusive(char const* path) noexcept;

} // namespace styx::os
