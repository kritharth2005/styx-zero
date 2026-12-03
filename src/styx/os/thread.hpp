#pragma once

// Thread naming (feature 2 §1: every thread is named, so `top -H`, core
// files and the liveness messages say which thread is which).

#include "styx/os/error.hpp"

#include <expected>

namespace styx::os {

// Names the calling thread. Linux limits a name to 15 characters.
[[nodiscard]] std::expected<void, Error> set_thread_name(char const* name) noexcept;

} // namespace styx::os
