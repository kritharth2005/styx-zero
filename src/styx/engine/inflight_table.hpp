#pragma once

// Jobs in flight on one owner, one table per direction (Feature 5 §5.1, A1).
// The owner opens a slot per job; whoever runs the job marks it done; the
// owner retires done slots in open order per peer, so a slow job delays only
// its own peer. A trial behind this interface: per-peer rings may replace it.

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"

#include <array>
#include <atomic>
#include <bit>
#include <optional>
#include <type_traits>

namespace styx::engine {

template <typename Job, usize N = 16>
    requires std::is_trivially_copyable_v<Job> && (N > 0 && N <= 32)
class InflightTable {
public:
    using SlotId = u32;
    static constexpr usize capacity = N;

    // --- owner thread only -----------------------------------------------------

    [[nodiscard]] bool full() const noexcept { return free_ == 0; }
    [[nodiscard]] usize open_count() const noexcept { return n_; }

    // Open slots of `peer`. The owner caps it so a stalled helper's peer
    // cannot fill the table and stall the others (§11.3, decision 0058).
    [[nodiscard]] usize open_for(u32 peer) const noexcept
    {
        usize k = 0;
        for (usize i = 0; i < n_; ++i) {
            k += at(slots_, at(order_, i)).peer == peer ? 1 : 0;
        }
        return k;
    }

    // Packets in `peer`'s open slots, the one still filling included (0060).
    [[nodiscard]] usize open_packets_for(u32 peer) const noexcept
        requires requires(Job const& j) { j.count; }
    {
        usize k = 0;
        for (usize i = 0; i < n_; ++i) {
            Slot const& slot = at(slots_, at(order_, i));
            k += slot.peer == peer ? slot.job.count : 0;
        }
        return k;
    }

    // A slot for `peer`'s next job, or empty when all N are busy (backpressure).
    [[nodiscard]] std::optional<SlotId> open(u32 peer, Job const& job) noexcept
    {
        if (free_ == 0) {
            return std::nullopt;
        }
        auto const s = static_cast<SlotId>(std::countr_zero(free_));
        free_ &= ~(u32{1} << s);
        Slot& slot = at(slots_, s);
        slot.job = job;
        slot.peer = peer;
        slot.state.store(open_state, std::memory_order_relaxed);
        at(order_, n_++) = static_cast<u8>(s);
        return s;
    }

    // Retires every done slot that no earlier unretired slot of its peer
    // precedes, calling f(slot, job) for each in open order. Returns how many.
    template <typename F>
    usize retire(F const& f) noexcept
    {
        std::array<u32, N> blocked{};
        usize nb = 0;
        usize kept = 0;
        usize done = 0;
        for (usize i = 0; i < n_; ++i) {
            SlotId const s = at(order_, i);
            Slot& slot = at(slots_, s);
            bool held = false;
            for (usize k = 0; k < nb; ++k) {
                held = held || at(blocked, k) == slot.peer;
            }
            if (!held && slot.state.load(std::memory_order_acquire) == done_state) {
                f(s, slot.job);
                slot.state.store(free_state, std::memory_order_relaxed);
                free_ |= u32{1} << s;
                ++done;
                continue;
            }
            if (!held) {
                at(blocked, nb++) = slot.peer;
            }
            at(order_, kept++) = static_cast<u8>(s);
        }
        n_ = kept;
        return done;
    }

    // --- owner, or the helper that took the slot's job ---------------------------

    [[nodiscard]] Job& job(SlotId s) noexcept { return at(slots_, checked(s)).job; }

    // The job ran: its bytes are written. Seq_cst: it releases them to the
    // owner, and orders before the caller's check of whether the owner sleeps.
    void complete(SlotId s) noexcept
    {
        Slot& slot = at(slots_, checked(s));
        STYX_ASSERT(slot.state.load(std::memory_order_relaxed) == open_state);
        slot.state.store(done_state, std::memory_order_seq_cst);
    }

    // --- owner thread only -----------------------------------------------------

    // Some done slot that retire() would take now: none of its peer's earlier
    // slots is open. A done slot behind one waits for that one's ring (0059).
    // Seq_cst, after the owner announces it sleeps (§4).
    [[nodiscard]] bool any_retirable() const noexcept
    {
        std::array<u32, N> seen{};
        usize ns = 0;
        for (usize i = 0; i < n_; ++i) {
            Slot const& slot = at(slots_, at(order_, i));
            bool first = true;
            for (usize k = 0; k < ns; ++k) {
                first = first && at(seen, k) != slot.peer;
            }
            if (!first) {
                continue;
            }
            if (slot.state.load(std::memory_order_seq_cst) == done_state) {
                return true;
            }
            at(seen, ns++) = slot.peer;
        }
        return false;
    }

private:
    static constexpr u8 free_state = 0;
    static constexpr u8 open_state = 1;
    static constexpr u8 done_state = 2;

    // One line per slot: the owner writes it at open, a helper reads the job
    // and writes the state (one line moved each way, §1).
    struct alignas(64) Slot {
        Job job{};
        u32 peer = 0;
        std::atomic<u8> state{free_state};
    };

    // Every index here is below N: slot ids come from the free mask, positions from n_.
    template <typename A>
    static auto& at(A& a, usize i) noexcept
    {
        return a[i]; // NOLINT(cppcoreguidelines-pro-bounds-constant-array-index)
    }

    [[nodiscard]] static SlotId checked(SlotId s) noexcept
    {
        STYX_ASSERT(s < N);
        return s;
    }

    std::array<Slot, N> slots_{};
    // Owner only: open slots in open order, and the free set.
    std::array<u8, N> order_{};
    usize n_ = 0;
    u32 free_ = static_cast<u32>((u64{1} << N) - 1);
};

} // namespace styx::engine
