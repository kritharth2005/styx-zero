#include "styx/engine/liveness.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"

#include <optional>
#include <span>

namespace styx::engine {

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): a count and a duration
LivenessMonitor::LivenessMonitor(usize threads, i64 limit_ns)
    : state_(threads)
    , limit_ns_(limit_ns)
{
}

std::optional<usize> LivenessMonitor::check(MonoTime now,
                                            std::span<ThreadSample const> samples) noexcept
{
    STYX_ASSERT(samples.size() == state_.size());
    std::optional<usize> stuck;
    for (usize i = 0; i < samples.size(); ++i) {
        State& s = state_[i];
        ThreadSample const& t = samples[i];
        if (!previous_ns_ || t.beats != s.beats || !t.pending) {
            s.beats = t.beats;
            s.stalled_since.reset();
            continue;
        }
        if (!s.stalled_since) {
            s.stalled_since = previous_ns_;
        }
        if (!stuck && now.ns - *s.stalled_since >= limit_ns_) {
            stuck = i;
        }
    }
    previous_ns_ = now.ns;
    return stuck;
}

} // namespace styx::engine
