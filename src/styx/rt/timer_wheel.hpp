#pragma once

// The engine's timer wheel (feature 2 §4.2): an exact hierarchical wheel
// with cascading (Varghese and Lauck, SOSP 1987). Tick 2^22 ns (about
// 4.19 ms), 4 levels of 256 slots.
//
// Placement. Time is counted in absolute ticks. A timer due at tick E goes
// to the lowest level L whose coarse tick, E >> 8L, is less than 256 ahead
// of the wheel's, slot (E >> 8L) & 255. Above level 0 it is therefore 1 to
// 255 coarse ticks ahead, so the slot of the wheel's current coarse tick
// is always empty at every level and a slot never holds two different
// coarse ticks. When the wheel reaches the start of a coarse tick that has
// an occupied slot at level L, it re-places that slot's timers, which land
// lower. Each timer moves at most 3 times.
//
// advance() jumps from one occupied slot to the next with the per-level
// 256-bit occupancy bitmaps (count-trailing-zeros), so its cost grows with
// the occupied slots it passes, not with elapsed ticks: 8 hours of suspend
// (6.9 million ticks) is not walked.
//
// Timing. A deadline is rounded up to a tick, and a timer fires in the
// first advance(now) whose tick has reached it: never early, late by less
// than one tick plus the caller's loop latency. A timer started for a time
// the wheel has already passed fires at the next tick.
//
// Owner: one thread (the control thread, §1). Nothing here is atomic.
// Timers are intrusive, so start and cancel are O(1) and never allocate.

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"

#include <array>
#include <optional>

namespace styx::rt {

inline constexpr int timer_tick_shift = 22;
inline constexpr i64 timer_tick_ns = i64{1} << timer_tick_shift;
inline constexpr int timer_levels = 4;
inline constexpr int timer_slot_shift = 8;
inline constexpr usize timer_slots = usize{1} << timer_slot_shift;
// The longest delay start() accepts: 255 top-level slots, 255 x 2^46 ns,
// about 203 days.
inline constexpr i64 timer_max_delay_ns = i64{255} << (timer_tick_shift + (3 * timer_slot_shift));
// A larger step of the clock between two advance() calls is reported as a
// TimeJump (§4.2): REKEY_TIMEOUT, 5 s.
inline constexpr i64 time_jump_ns = 5 * ns_per_s;

// The clock moved by more than time_jump_ns between two advance() calls
// (a suspend, a stalled loop). Delivered before the timers that expired.
struct TimeJump {
    i64 elapsed_ns;
};

namespace detail {
struct TimerLink {
    TimerLink* prev = this;
    TimerLink* next = this;
};
} // namespace detail

class TimerWheel;

// Embedded in its owner. Must not be armed when destroyed (it cannot
// unlink itself: it does not know its wheel), so the owner cancels first.
class Timer : private detail::TimerLink {
public:
    // Runs on the wheel's thread inside advance(); `now` is advance's
    // argument. May start and cancel any timer, this one included. Must not
    // block.
    using Fn = void (*)(void* ctx, MonoTime now) noexcept;

    Timer(Fn fn, void* ctx) noexcept
        : fn_(fn)
        , ctx_(ctx)
    {
        STYX_ASSERT(fn != nullptr);
    }
    ~Timer() { STYX_ASSERT(!armed()); }
    Timer(Timer const&) = delete;
    Timer& operator=(Timer const&) = delete;
    Timer(Timer&&) = delete;
    Timer& operator=(Timer&&) = delete;

    [[nodiscard]] bool armed() const noexcept { return where_ != unarmed; }
    // The deadline of the last start(); meaningful while armed.
    [[nodiscard]] MonoTime deadline() const noexcept { return deadline_; }

private:
    friend class TimerWheel;
    static constexpr u16 unarmed = 0xFFFF;

    Fn fn_;
    void* ctx_;
    i64 tick_ = 0; // the tick it fires at
    MonoTime deadline_{};
    u16 where_ = unarmed; // level * 256 + slot, or unarmed
};

class TimerWheel {
public:
    using JumpFn = void (*)(void* ctx, TimeJump jump) noexcept;

    // `now` is the wheel's starting time (CLOCK_BOOTTIME, >= 0). on_jump
    // may be null.
    explicit TimerWheel(MonoTime now, JumpFn on_jump = nullptr, void* jump_ctx = nullptr) noexcept;
    // Disarms every timer still on the wheel.
    ~TimerWheel();
    TimerWheel(TimerWheel const&) = delete;
    TimerWheel& operator=(TimerWheel const&) = delete;
    TimerWheel(TimerWheel&&) = delete;
    TimerWheel& operator=(TimerWheel&&) = delete;

    // Arms `t` to fire at `deadline`, re-arming it if it was armed. The
    // deadline must be at most timer_max_delay_ns after now().
    void start(Timer& t, MonoTime deadline) noexcept;

    // Disarms `t`; nothing if it was not armed.
    void cancel(Timer& t) noexcept;

    // Moves the wheel to `now` (never backwards): first a TimeJump if `now`
    // is more than time_jump_ns past the previous advance, then every
    // timer due by now's tick fires, in tick order.
    void advance(MonoTime now) noexcept;

    // When advance() next has work: a timer's tick or a cascade boundary,
    // at or before the earliest timer's tick. Arm the timerfd to it.
    // Nothing when no timer is armed.
    [[nodiscard]] std::optional<MonoTime> next_event() const noexcept;

    // The `now` of the last advance (or of construction).
    [[nodiscard]] MonoTime now() const noexcept { return now_; }
    [[nodiscard]] usize armed() const noexcept { return armed_; }

private:
    using Bitmap = std::array<u64, timer_slots / 64>;
    using Link = detail::TimerLink;

    // The timer a list link (not a slot head) belongs to.
    static Timer& timer_of(Link& link) noexcept;
    void insert(Timer& t) noexcept;
    void unlink(Timer& t) noexcept;
    [[nodiscard]] std::optional<i64> next_event_tick() const noexcept;
    void cascade(int level, usize slot) noexcept;
    void fire(usize slot, MonoTime now) noexcept;
    Link& head(int level, usize slot) noexcept;
    Bitmap& bitmap(int level) noexcept;
    [[nodiscard]] Bitmap const& bitmap(int level) const noexcept;

    std::array<std::array<Link, timer_slots>, timer_levels> slots_{};
    std::array<Bitmap, timer_levels> occupied_{};
    MonoTime now_;
    i64 tick_; // the wheel's tick: every timer due by it has fired
    usize armed_ = 0;
    JumpFn on_jump_;
    void* jump_ctx_;
};

} // namespace styx::rt
