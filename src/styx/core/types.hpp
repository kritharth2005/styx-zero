#pragma once

#include <cstddef>
#include <cstdint>

namespace styx {

using u8 = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;

using i8 = std::int8_t;
using i16 = std::int16_t;
using i32 = std::int32_t;
using i64 = std::int64_t;

using usize = std::size_t;

// Wire counters and nonces are 64-bit on every target, 32-bit builds
// included (feature 1, §5).
static_assert(sizeof(u64) == 8);

} // namespace styx
