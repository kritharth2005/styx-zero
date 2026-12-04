#pragma once

// The control thread's loop (feature 2 §1): signals through a signalfd,
// the timer wheel through a timerfd, results from the handshake thread and
// rare events from the workers through its doorbell. It drives the
// lifecycle policy (§9.3), sends keepalives, and writes the engine's event
// log. It never touches packet buffers.

#include "styx/engine/runtime.hpp"
#include "styx/os/signals.hpp"

#include <memory>

namespace styx::engine {

class Control;
struct ControlDeleter {
    void operator()(Control* c) const noexcept;
};
using ControlPtr = std::unique_ptr<Control, ControlDeleter>;

// Builds the control loop (its timer wheel, timerfd and epoll): part of
// §8.1 step 6, before READY. Null on failure, which it logs.
[[nodiscard]] ControlPtr make_control(Runtime& rt, os::SignalFd const& signals) noexcept;

// Runs until SIGTERM or SIGINT, then sets rt.stopping and rings every
// doorbell; the caller joins the threads. Returns the exit code.
[[nodiscard]] int run_control(Runtime& rt, Control& control) noexcept;

// Logs the counters of every thread ("summary" event). After the threads
// are joined.
void log_summary(Runtime const& rt) noexcept;

} // namespace styx::engine
