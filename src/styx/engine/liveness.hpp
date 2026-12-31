#pragma once

// The liveness rule (feature 2 §8.3, A7): a thread that has pending work
// and makes no progress for 5 s is stuck, and the engine aborts. Control
// samples every other thread once a second: its heartbeat (+1 per loop
// iteration) and whether work is waiting for it (a ring not empty, or a
// doorbell or socket readable). Kept apart from the control thread so the
// rule is tested without threads or time.
//
// Control thread only. Nothing here allocates after construction.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"

#include <optional>
#include <span>
#include <vector>

namespace styx::engine {

inline constexpr i64 liveness_limit_ns = 5 * ns_per_s; // A7

struct ThreadSample {
    u64 beats = 0;
    bool pending = false;
};

class LivenessMonitor {
public:
    explicit LivenessMonitor(usize threads, i64 limit_ns = liveness_limit_ns);

    // Takes one sample per thread, in a fixed order. Returns the index of a
    // thread whose heartbeat has not moved since a sample at least
    // `limit_ns` before `now` while every sample since showed pending work;
    // nullopt if none.
    //
    // A stall starts at the previous sample (the heartbeat had that value
    // then already). Sampled every second, a thread that wedges between
    // samples c0 and c1 is caught at c1 + 5 s: at most 6 s after it wedged,
    // plus however late the samples run.
    [[nodiscard]] std::optional<usize> check(MonoTime now,
                                             std::span<ThreadSample const> samples) noexcept;
    // After a time jump: the next check only takes samples, so a suspend
    // does not count as a stall.
    void restart() noexcept { previous_ns_.reset(); }

private:
    struct State {
        u64 beats = 0;
        std::optional<i64> stalled_since; // ns
    };
    std::vector<State> state_;
    i64 limit_ns_;
    std::optional<i64> previous_ns_; // the previous check's time
};

} // namespace styx::engine
