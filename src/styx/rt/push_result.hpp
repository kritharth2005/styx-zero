#pragma once

#include "styx/core/types.hpp"

namespace styx::rt {

// Destructive interference size, fixed rather than taken from
// std::hardware_destructive_interference_size, whose value GCC warns may
// change between compiler versions (-Winterference-size) and so must not
// shape a layout. 64 bytes on every x86-64 and most AArch64 cores.
inline constexpr usize cache_line = 64;

// The result of a push that reports whether the consumer must be woken
// (feature 2 §2: "a producer rings [the doorbell] only when the ring went
// from empty to non-empty"). pushed_wake is reported only for such a
// transition, and only when the consumer had also announced that it was
// about to sleep waiting for this element; a busy consumer needs no bell.
enum class PushResult : u8 {
    full,        // nothing pushed
    pushed,      // pushed; the consumer is not waiting for this element
    pushed_wake, // pushed into a ring the consumer drained and is sleeping on: ring its doorbell
};

} // namespace styx::rt
