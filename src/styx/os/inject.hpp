#pragma once

// Startup fault injection (feature 2 §11, §12 M4; decision 0025). Tests
// substitute this layer: tests/engine-testhooks/ compiles a second copy of
// styx::os (and of the libraries above it) with STYX_FAULT_POINTS=1 and
// defines `fault_point` there. Every other build, release included, has
// STYX_FAULT_POINTS undefined: `injected` is a constant false, so neither
// the check nor the symbol exists in styx-engine.
//
// Only the system calls of the start path go through `injected`. The hot
// path's calls (recv/send batches, TUN reads and writes, epoll_wait,
// doorbells, clocks) do not.

#include <cerrno>

namespace styx::os {

#if STYX_FAULT_POINTS
// Defined by the test program that links the fault-point build: true if
// this call, named as in os::Error::call, is to fail. Thread-safe.
[[nodiscard]] bool fault_point(char const* call) noexcept;
#endif

// True, with errno set to EIO, if the fault-point build was told to fail
// this call; the caller then takes its normal error path.
[[nodiscard]] inline bool injected([[maybe_unused]] char const* call) noexcept
{
#if STYX_FAULT_POINTS
    if (fault_point(call)) {
        errno = EIO;
        return true;
    }
#endif
    return false;
}

} // namespace styx::os
