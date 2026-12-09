#pragma once

// The engine's log lines: "styx-engine: " followed by the parts, one
// write(2) to stderr, where systemd's journal collects them. Messages name
// the startup step or event and never contain keys, packet bytes or
// addresses from inside the tunnel (docs/ENGINEERING.md).

#include "styx/core/types.hpp"
#include "styx/os/error.hpp"

#include <array>
#include <limits>

#include <initializer_list>
#include <string_view>

namespace styx::engine {

// Formats into a fixed stack buffer (no allocation) and truncates past it.
void log(std::initializer_list<std::string_view> parts) noexcept;

// An event line for the tests and the journal: "t=<seconds> <what>", then
// a space and the detail parts joined as given, where t is CLOCK_MONOTONIC (the clock the netns
// test tools use). Control thread only. Never a key, packet byte or inner address.
void log_event(std::string_view what, std::initializer_list<std::string_view> detail = {}) noexcept;

// A decimal number formatted on the stack, for log parts.
class Num {
public:
    explicit Num(u64 v) noexcept;
    [[nodiscard]] std::string_view view() const noexcept { return {buf_.data(), len_}; }
    operator std::string_view() const noexcept { return view(); } // NOLINT(*-explicit-*): log parts

private:
    std::array<char, std::numeric_limits<u64>::digits10 + 2> buf_{};
    usize len_ = 0;
};

// "<step>: <call>: <errno description>"
void log_error(std::string_view step, os::Error const& e) noexcept;

} // namespace styx::engine
