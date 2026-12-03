#pragma once

// The engine's log lines: "styx-engine: " followed by the parts, one
// write(2) to stderr, where systemd's journal collects them. Messages name
// the startup step or event and never contain keys, packet bytes or
// addresses from inside the tunnel (CLAUDE.md).

#include "styx/os/error.hpp"

#include <initializer_list>
#include <string_view>

namespace styx::engine {

// Formats into a fixed stack buffer (no allocation) and truncates past it.
void log(std::initializer_list<std::string_view> parts) noexcept;

// "<step>: <call>: <errno description>"
void log_error(std::string_view step, os::Error const& e) noexcept;

} // namespace styx::engine
