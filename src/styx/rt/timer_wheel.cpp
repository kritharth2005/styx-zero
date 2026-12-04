#include "styx/rt/timer_wheel.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"

#include <algorithm>
#include <bit>
#include <optional>
#include <tuple>

namespace styx::rt {

namespace {

constexpr i64 slot_mask = static_cast<i64>(timer_slots) - 1;

constexpr int shift_of(int level) noexcept
{
    return level * timer_slot_shift;
}

// The first occupied slot strictly after `from`, going round; `from` itself
// is checked last. Nothing if the bitmap is empty.
template <class Bitmap>
std::optional<usize> next_occupied(Bitmap const& bits, usize from) noexcept
{
    constexpr usize words = std::tuple_size_v<Bitmap>;
    usize const start = (from + 1) % timer_slots;
    usize const first_word = start / 64;
    for (usize i = 0; i <= words; ++i) {
        usize const w = (first_word + i) % words;
        u64 word = bits[w]; // NOLINT(*-constant-array-index): w < words
        if (i == 0) {
            word &= ~u64{0} << (start % 64); // bits at or after start
        } else if (i == words) {
            word &= (u64{1} << (start % 64)) - 1; // wrapped: bits before start
        }
        if (word != 0) {
            return (w * 64) + static_cast<usize>(std::countr_zero(word));
        }
    }
    return std::nullopt;
}

} // namespace

// Every link in a slot list, other than the slot's head, is the TimerLink
// base of a Timer (intrusive list).
Timer& TimerWheel::timer_of(Link& link) noexcept
{
    return static_cast<Timer&>(link); // NOLINT(*-static-cast-downcast): see above
}

TimerWheel::TimerWheel(MonoTime now, JumpFn on_jump, void* jump_ctx) noexcept
    : now_(now)
    , tick_(now.ns >> timer_tick_shift)
    , on_jump_(on_jump)
    , jump_ctx_(jump_ctx)
{
    STYX_ASSERT(now.ns >= 0);
}

TimerWheel::~TimerWheel()
{
    for (int level = 0; level < timer_levels; ++level) {
        for (usize slot = 0; slot < timer_slots; ++slot) {
            Link& h = head(level, slot);
            while (h.next != &h) {
                auto& t = timer_of(*h.next);
                unlink(t);
            }
        }
    }
}

TimerWheel::Link& TimerWheel::head(int level, usize slot) noexcept
{
    STYX_ASSERT(level >= 0);
    STYX_ASSERT(level < timer_levels);
    STYX_ASSERT(slot < timer_slots);
    // NOLINTNEXTLINE(*-constant-array-index): bounds asserted above
    return slots_[static_cast<usize>(level)][slot];
}

TimerWheel::Bitmap& TimerWheel::bitmap(int level) noexcept
{
    STYX_ASSERT(level >= 0);
    STYX_ASSERT(level < timer_levels);
    return occupied_[static_cast<usize>(level)]; // NOLINT(*-constant-array-index): asserted
}

TimerWheel::Bitmap const& TimerWheel::bitmap(int level) const noexcept
{
    STYX_ASSERT(level >= 0);
    STYX_ASSERT(level < timer_levels);
    return occupied_[static_cast<usize>(level)]; // NOLINT(*-constant-array-index): asserted
}

void TimerWheel::insert(Timer& t) noexcept
{
    // The tick is never behind the wheel's: start() moves a past deadline
    // to the next tick, and a cascade re-places a timer no later than the
    // start of its own coarse tick.
    STYX_ASSERT(t.tick_ >= tick_);
    int level = 0;
    while ((t.tick_ >> shift_of(level)) - (tick_ >> shift_of(level)) >=
           static_cast<i64>(timer_slots)) {
        ++level;
        STYX_ASSERT(level < timer_levels); // start() checked the range
    }
    auto const slot = static_cast<usize>((t.tick_ >> shift_of(level)) & slot_mask);
    Link& h = head(level, slot);
    Link& link = t;
    link.prev = h.prev;
    link.next = &h;
    h.prev->next = &link;
    h.prev = &link;
    // NOLINTNEXTLINE(*-constant-array-index): slot < 256
    bitmap(level)[slot / 64] |= u64{1} << (slot % 64);
    t.where_ = static_cast<u16>((static_cast<usize>(level) * timer_slots) + slot);
}

void TimerWheel::unlink(Timer& t) noexcept
{
    STYX_ASSERT(t.armed());
    Link& link = t;
    link.prev->next = link.next;
    link.next->prev = link.prev;
    link.prev = &link;
    link.next = &link;
    // A timer in fire()'s local list still names the slot it came from,
    // which is empty then (no timer can be placed in the slot being fired),
    // so this only clears a bit that is already clear.
    int const level = t.where_ / static_cast<int>(timer_slots);
    usize const slot = t.where_ % timer_slots;
    if (Link const& h = head(level, slot); h.next == &h) {
        // NOLINTNEXTLINE(*-constant-array-index): slot < 256
        bitmap(level)[slot / 64] &= ~(u64{1} << (slot % 64));
    }
    t.where_ = Timer::unarmed;
    --armed_;
}

void TimerWheel::start(Timer& t, MonoTime deadline) noexcept
{
    STYX_ASSERT(deadline - now_ <= timer_max_delay_ns);
    if (t.armed()) {
        unlink(t);
    }
    // Rounded up, so it never fires early; at the earliest the next tick.
    i64 const tick = deadline.ns <= 0 ? 0 : ((deadline.ns - 1) >> timer_tick_shift) + 1;
    t.tick_ = std::max(tick, tick_ + 1);
    t.deadline_ = deadline;
    ++armed_;
    insert(t);
}

void TimerWheel::cancel(Timer& t) noexcept
{
    if (t.armed()) {
        unlink(t);
    }
}

std::optional<i64> TimerWheel::next_event_tick() const noexcept
{
    std::optional<i64> best;
    for (int level = 0; level < timer_levels; ++level) {
        i64 const coarse = tick_ >> shift_of(level);
        auto const here = static_cast<usize>(coarse & slot_mask);
        std::optional<usize> const slot = next_occupied(bitmap(level), here);
        if (!slot) {
            continue;
        }
        // 1 to 255 coarse ticks ahead (the current slot is always empty).
        auto const ahead = static_cast<i64>((*slot - here) & (timer_slots - 1));
        STYX_ASSERT(ahead != 0);
        i64 const at = (coarse + ahead) << shift_of(level);
        if (!best || at < *best) {
            best = at;
        }
        // Higher levels have events only at multiples of 2^(8 * level),
        // none before the next such boundary: stop if this one comes first.
        int const up = shift_of(level + 1);
        if (level + 1 < timer_levels && *best < (((tick_ >> up) + 1) << up)) {
            break;
        }
    }
    return best;
}

std::optional<MonoTime> TimerWheel::next_event() const noexcept
{
    std::optional<i64> const tick = next_event_tick();
    if (!tick) {
        return std::nullopt;
    }
    return MonoTime{*tick << timer_tick_shift};
}

void TimerWheel::cascade(int level, usize slot) noexcept
{
    Link& h = head(level, slot);
    // NOLINTNEXTLINE(*-constant-array-index): slot < 256
    bitmap(level)[slot / 64] &= ~(u64{1} << (slot % 64));
    // Detach the list, then re-place each timer; none comes back here
    // (they land at least one level lower).
    Link moving;
    if (h.next == &h) {
        return;
    }
    moving.next = h.next;
    moving.prev = h.prev;
    moving.next->prev = &moving;
    moving.prev->next = &moving;
    h.next = &h;
    h.prev = &h;
    while (moving.next != &moving) {
        auto& t = timer_of(*moving.next);
        Link const& link = t;
        moving.next = link.next;
        link.next->prev = &moving;
        insert(t);
    }
}

void TimerWheel::fire(usize slot, MonoTime now) noexcept
{
    Link& h = head(0, slot);
    // NOLINTNEXTLINE(*-constant-array-index): slot < 256
    bitmap(0)[slot / 64] &= ~(u64{1} << (slot % 64));
    if (h.next == &h) {
        return;
    }
    // Move the slot to a local list first: callbacks may start and cancel
    // timers, this slot's included.
    Link due;
    due.next = h.next;
    due.prev = h.prev;
    due.next->prev = &due;
    due.prev->next = &due;
    h.next = &h;
    h.prev = &h;
    while (due.next != &due) {
        auto& t = timer_of(*due.next);
        unlink(t);
        t.fn_(t.ctx_, now);
    }
}

void TimerWheel::advance(MonoTime now) noexcept
{
    STYX_ASSERT(now >= now_);
    i64 const elapsed = now - now_;
    now_ = now;
    if (elapsed > time_jump_ns && on_jump_ != nullptr) {
        on_jump_(jump_ctx_, TimeJump{.elapsed_ns = elapsed});
    }
    i64 const target = now.ns >> timer_tick_shift;
    for (;;) {
        std::optional<i64> const at = next_event_tick();
        if (!at || *at > target) {
            break;
        }
        tick_ = *at;
        for (int level = timer_levels - 1; level >= 1; --level) {
            if ((tick_ & ((i64{1} << shift_of(level)) - 1)) == 0) {
                cascade(level, static_cast<usize>((tick_ >> shift_of(level)) & slot_mask));
            }
        }
        fire(static_cast<usize>(tick_ & slot_mask), now);
    }
    tick_ = target;
}

} // namespace styx::rt
