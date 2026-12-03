#pragma once

#include "styx/core/types.hpp"

namespace styx::rt {

// Destructive interference size, fixed rather than taken from
// std::hardware_destructive_interference_size, whose value GCC warns may
// change between compiler versions (-Winterference-size) and so must not
// shape a layout. 64 bytes on every x86-64 and most AArch64 cores.
inline constexpr usize cache_line = 64;

// The result of a push that reports whether the consumer may need waking
// (feature 2 §2: "a producer rings [the doorbell] only when the ring went
// from empty to non-empty").
enum class PushResult : u8 {
    full,             // nothing pushed
    pushed,           // pushed; the consumer had not drained up to here
    pushed_was_empty, // pushed into an empty ring: ring the consumer's doorbell
};

} // namespace styx::rt
