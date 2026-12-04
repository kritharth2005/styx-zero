#pragma once

// Reconcile (feature 2 §8.1 step 8): a static list of idempotent steps,
// run in order on every start, each logged, each repairing what a crash
// left. This feature registers one: a check that no other process holds
// the TUN device. Later features add their steps to `reconcile_steps`.

#include "styx/engine/runtime.hpp"

#include <array>
#include <string_view>

namespace styx::engine {

struct ReconcileStep {
    std::string_view name;
    // True if the step succeeded (or had nothing to repair). On failure it
    // logs why; the engine exits 1.
    bool (*run)(Runtime const& rt) noexcept;
};

[[nodiscard]] bool check_tun_not_held(Runtime const& rt) noexcept;

inline constexpr std::array<ReconcileStep, 1> reconcile_steps = {{
    {.name = "tun-not-held", .run = &check_tun_not_held},
}};

// Runs every step in order; false at the first failure.
[[nodiscard]] bool reconcile(Runtime const& rt) noexcept;

} // namespace styx::engine
