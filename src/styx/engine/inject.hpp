#pragma once

// The engine's fault point (feature 2 §12 M4; decision 0025): the worker
// loop calls it once per wakeup, so a test can wedge a worker and watch the
// liveness check (§8.3) abort the process. It exists only in the
// fault-point build that tests/engine-testhooks/ compiles from these
// sources with STYX_FAULT_POINTS=1; in every other build, release
// included, neither the call nor the symbol exists (see
// styx/os/inject.hpp).

#include "styx/core/types.hpp"

namespace styx::engine {

#if STYX_FAULT_POINTS
// Defined by the test program that links the fault-point build. May block
// forever.
void worker_fault_point(u32 worker) noexcept;
#endif

} // namespace styx::engine
