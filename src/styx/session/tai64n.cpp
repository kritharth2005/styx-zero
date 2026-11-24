#include "styx/session/tai64n.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/proto/constants.hpp"

#include <algorithm>
#include <optional>

namespace styx::session {
namespace {

u32 round_ns(u32 ns) noexcept
{
    return ns - (ns % proto::timestamp_step_ns);
}

// Big-endian: the most significant byte first.
Tai64n encode(WallTime rounded) noexcept
{
    Tai64n t{};
    u64 const s = proto::tai64n_base + static_cast<u64>(rounded.unix_seconds);
    for (usize i = 0; i < 8; ++i) {
        t.at(i) = static_cast<u8>(s >> (8U * (8 - 1 - i)));
    }
    for (usize i = 0; i < 4; ++i) {
        t.at(8 + i) = static_cast<u8>(rounded.nanoseconds >> (8U * (4 - 1 - i)));
    }
    return t;
}

} // namespace

Tai64n tai64n(WallTime wall) noexcept
{
    return encode(
        WallTime{.unix_seconds = wall.unix_seconds, .nanoseconds = round_ns(wall.nanoseconds)});
}

bool tai64n_newer(Tai64n const& a, Tai64n const& b) noexcept
{
    return std::ranges::lexicographical_compare(b, a);
}

Tai64n TimestampSource::next(WallTime wall) noexcept
{
    Value const now{.seconds = wall.unix_seconds, .nanoseconds = round_ns(wall.nanoseconds)};
    Value chosen = now;
    if (last_ && !(now > *last_)) {
        if (now < *last_) {
            ++behind_;
        }
        chosen = *last_;
        chosen.nanoseconds += proto::timestamp_step_ns;
        if (chosen.nanoseconds >= static_cast<u32>(ns_per_s)) {
            // §2.3: a step that would reach one second moves to the next
            // whole second, so the field stays a multiple of 2^24 below 1e9.
            chosen.seconds += 1;
            chosen.nanoseconds = 0;
        }
    }
    last_ = chosen;
    return encode(WallTime{.unix_seconds = chosen.seconds, .nanoseconds = chosen.nanoseconds});
}

std::optional<Tai64n> TimestampSource::last_sent() const noexcept
{
    if (!last_) {
        return std::nullopt;
    }
    return encode(WallTime{.unix_seconds = last_->seconds, .nanoseconds = last_->nanoseconds});
}

void TimestampSource::restore_last_sent(Tai64n const& t) noexcept
{
    u64 s = 0;
    for (usize i = 0; i < 8; ++i) {
        s = (s << 8U) | t.at(i);
    }
    u32 ns = 0;
    for (usize i = 8; i < tai64n_size; ++i) {
        ns = (ns << 8U) | t.at(i);
    }
    last_ = Value{.seconds = static_cast<i64>(s - proto::tai64n_base), .nanoseconds = round_ns(ns)};
}

} // namespace styx::session
