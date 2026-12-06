#pragma once

// A RandomSource whose output is fixed by a 32-byte seed (feature 2 §10,
// CF-3). Test code only, in the styx_testing library: cmake/StyxEngineGuards.cmake
// refuses any configuration in which styx-engine links it, and the
// release-audit tests check that its name is not in the release binary.

#include "styx/core/types.hpp"
#include "styx/session/random.hpp"

#include <array>
#include <span>

namespace styx::testing {

class DeterministicRandom final : public session::RandomSource {
public:
    explicit DeterministicRandom(std::span<u8 const, 32> seed) noexcept;

    // Block i of the stream is BLAKE2s(seed || i as u64 little-endian);
    // the bytes of each fill() continue where the last one stopped.
    void fill(std::span<u8> out) noexcept override;

private:
    void next_block() noexcept;

    std::array<u8, 32> seed_{};
    std::array<u8, 32> block_{};
    usize used_ = 32; // bytes of block_ already handed out
    u64 counter_ = 0;
};

} // namespace styx::testing
