#pragma once

// Randomness for the handshake: ephemeral keys, the cookie secret and
// cookie-reply nonces, and the rate limiter's hash key. An interface, so
// tests can supply the exact bytes the golden vectors were made with.

#include "styx/core/types.hpp"

#include <span>

namespace styx::session {

class RandomSource {
public:
    RandomSource() = default;
    virtual ~RandomSource() = default;
    RandomSource(RandomSource const&) = delete;
    RandomSource& operator=(RandomSource const&) = delete;
    RandomSource(RandomSource&&) = delete;
    RandomSource& operator=(RandomSource&&) = delete;

    // Fill `out` with random bytes. Never fails: a source that cannot
    // deliver aborts the process (invariant 8), since keys made without
    // randomness would be worse than stopping.
    virtual void fill(std::span<u8> out) noexcept = 0;
};

// getrandom(2) from the kernel's CSPRNG.
class SystemRandom final : public RandomSource {
public:
    void fill(std::span<u8> out) noexcept override;
};

} // namespace styx::session
