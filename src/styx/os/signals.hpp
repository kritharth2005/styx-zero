#pragma once

// Signal handling for the engine (feature 2 §1, §8.1 step 1, §8.2): every
// signal is blocked in every thread, and the control thread receives the
// ones it acts on through a signalfd.

#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <expected>
#include <initializer_list>
#include <utility>

namespace styx::os {

// Blocks every blockable signal in the calling thread. Threads created
// afterwards inherit the mask, so main() calls this before any thread
// starts. SIGKILL and SIGSTOP cannot be blocked; synchronous faults
// (SIGSEGV, SIGBUS, SIGFPE, SIGILL) still kill the process even when
// blocked.
[[nodiscard]] std::expected<void, Error> block_all_signals() noexcept;

// SIGPIPE's disposition becomes "ignore", so writing to a closed socket or
// pipe returns EPIPE instead of a pending signal that nothing reads.
[[nodiscard]] std::expected<void, Error> ignore_sigpipe() noexcept;

// A signalfd for a set of signals, which must already be blocked.
class SignalFd {
public:
    [[nodiscard]] static std::expected<SignalFd, Error>
    create(std::initializer_list<int> signals) noexcept;

    // Blocks until one of the signals is pending, consumes it and returns
    // its number. Retries EINTR.
    [[nodiscard]] std::expected<int, Error> wait() const noexcept;

    [[nodiscard]] int fd() const noexcept { return fd_.get(); }

private:
    explicit SignalFd(Fd fd) noexcept
        : fd_(std::move(fd))
    {
    }
    Fd fd_;
};

} // namespace styx::os
