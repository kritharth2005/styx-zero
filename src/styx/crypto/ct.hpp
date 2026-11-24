#pragma once

// Constant-time comparison for MACs (feature 1 §3 steps 2 and 3).
//
// The running time and memory accesses depend only on the length, which is
// public. AEAD tags are compared inside HACL*'s decryption, which already
// does this (decision 0014).

#include "styx/core/types.hpp"

#include <span>

namespace styx::crypto {

// True if `a` and `b` hold the same bytes. Both must have the same length.
[[nodiscard]] bool ct_equal(std::span<u8 const> a, std::span<u8 const> b) noexcept;

} // namespace styx::crypto
