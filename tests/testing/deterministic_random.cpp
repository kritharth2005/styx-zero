#include "deterministic_random.hpp"

#include "styx/core/types.hpp"
#include "styx/crypto/blake2s.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <span>

namespace styx::testing {

DeterministicRandom::DeterministicRandom(std::span<u8 const, 32> seed) noexcept
{
    std::ranges::copy(seed, seed_.begin());
}

void DeterministicRandom::next_block() noexcept
{
    std::array<u8, 40> in{};
    std::ranges::copy(seed_, in.begin());
    for (usize i = 0; i < 8; ++i) {
        in.at(32 + i) = static_cast<u8>(counter_ >> (8U * i));
    }
    ++counter_;
    crypto::hash(block_, in);
    used_ = 0;
}

void DeterministicRandom::fill(std::span<u8> out) noexcept
{
    while (!out.empty()) {
        if (used_ == block_.size()) {
            next_block();
        }
        usize const n = std::min(out.size(), block_.size() - used_);
        std::copy_n(block_.begin() + static_cast<std::ptrdiff_t>(used_), n, out.begin());
        used_ += n;
        out = out.subspan(n);
    }
}

} // namespace styx::testing
