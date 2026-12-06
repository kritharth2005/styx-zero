#pragma once

// The engine's clock (feature 2 §4.1): CLOCK_BOOTTIME, so time spent
// suspended counts toward key ages. Check K2 (decision 0021) confirmed that
// the C library serves it from the vDSO without entering the kernel; at
// about 20 ns a read, workers still read it once per wakeup, never per
// packet.

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"

#include <time.h> // NOLINT(modernize-deprecated-headers): clock_gettime, CLOCK_BOOTTIME

namespace styx::os {

// Nanoseconds of CLOCK_BOOTTIME. It cannot fail for a valid clock id and
// pointer, so a failure is an internal error and aborts.
[[nodiscard]] inline MonoTime boottime_now() noexcept
{
    timespec ts{};
    // Tidy attributes CLOCK_BOOTTIME to <linux/time.h>, which clashes with
    // <time.h>, the header that declares it for user space.
    int const rc = ::clock_gettime(CLOCK_BOOTTIME, &ts); // NOLINT(misc-include-cleaner)
    STYX_ASSERT(rc == 0);
    return MonoTime{(static_cast<i64>(ts.tv_sec) * ns_per_s) + static_cast<i64>(ts.tv_nsec)};
}

// CLOCK_MONOTONIC, for the time stamps of the engine's event log lines
// only: the test tools pace and report on this clock.
[[nodiscard]] inline MonoTime monotonic_now() noexcept
{
    timespec ts{};
    int const rc = ::clock_gettime(CLOCK_MONOTONIC, &ts);
    STYX_ASSERT(rc == 0);
    return MonoTime{(static_cast<i64>(ts.tv_sec) * ns_per_s) + static_cast<i64>(ts.tv_nsec)};
}

// CLOCK_REALTIME, for TAI64N timestamps only (feature 1 §2.3). Called
// once per initiation on the handshake thread.
[[nodiscard]] inline WallTime realtime_now() noexcept
{
    timespec ts{};
    int const rc = ::clock_gettime(CLOCK_REALTIME, &ts); // NOLINT(misc-include-cleaner): as above
    STYX_ASSERT(rc == 0);
    return WallTime{.unix_seconds = static_cast<i64>(ts.tv_sec),
                    .nanoseconds = static_cast<u32>(ts.tv_nsec)};
}

} // namespace styx::os
