#pragma once

// The engine's clock (feature 2 §4.1). `MonoTime` is CLOCK_BOOTTIME in
// nanoseconds everywhere in the engine, so key ages include time spent
// suspended. Workers call this once per wakeup, never per packet.

#include "styx/core/time.hpp"
#include "styx/os/clock.hpp"

namespace styx::rt {

[[nodiscard]] inline MonoTime clock_now() noexcept
{
    return os::boottime_now();
}

} // namespace styx::rt
