#pragma once

// Bounded multi-producer, single-consumer ring (feature 2 §2): an array of
// cells, each with a sequence number (Vyukov's bounded queue, with the
// consumer side reduced to one thread).
//
// A push claims a slot with one compare-and-swap on the shared enqueue
// index (retried only when another producer won the same slot), copies the
// element in and publishes it with a release store of the cell's sequence
// number. A pop does no atomic read-modify-write: the consumer owns the
// dequeue index, checks the cell's sequence number (acquire), copies the
// element out and hands the cell back with a release store.
//
// try_push_notify publishes with a sequentially consistent store and then
// loads the dequeue index, to report whether the consumer was waiting for
// exactly this cell (doorbell.hpp). If an earlier producer has claimed a
// slot but not yet published it, the consumer is waiting for that one, and
// that producer reports the wakeup when it publishes.
//
// Elements are trivially copyable; capacity is a power of two. Storage is
// allocated once, by create(), at startup.

#include "styx/core/types.hpp"
#include "styx/rt/push_result.hpp"

#include <atomic>
#include <bit>
#include <cstddef>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <type_traits>

namespace styx::rt {

template <typename T>
    requires std::is_trivially_copyable_v<T> && std::is_default_constructible_v<T>
class MpscRing {
public:
    // Capacity is `min_capacity` rounded up to a power of two (at least 2).
    // Empty if allocation fails.
    [[nodiscard]] static std::optional<MpscRing> create(usize min_capacity) noexcept
    {
        if (min_capacity > (usize{1} << (8 * sizeof(usize) - 2))) {
            return std::nullopt;
        }
        usize const cap = std::bit_ceil(min_capacity < 2 ? usize{2} : min_capacity);
        std::unique_ptr<Shared> shared(new (std::nothrow) Shared{});
        std::unique_ptr<Cell[]> cells(new (std::nothrow) Cell[cap]); // NOLINT(*-avoid-c-arrays)
        if (!shared || !cells) {
            return std::nullopt;
        }
        for (usize i = 0; i < cap; ++i) {
            cells[i].seq.store(i, std::memory_order_relaxed);
        }
        return MpscRing(std::move(shared), std::move(cells), cap);
    }

    [[nodiscard]] usize capacity() const noexcept { return mask_ + 1; }

    // --- any thread --------------------------------------------------------

    [[nodiscard]] bool try_push(T const& v) noexcept
    {
        Cell* const cell = claim();
        if (cell == nullptr) {
            return false;
        }
        usize const pos = cell->seq.load(std::memory_order_relaxed);
        cell->value = v;
        cell->seq.store(pos + 1, std::memory_order_release);
        return true;
    }

    [[nodiscard]] PushResult try_push_notify(T const& v) noexcept
    {
        Cell* const cell = claim();
        if (cell == nullptr) {
            return PushResult::full;
        }
        usize const pos = cell->seq.load(std::memory_order_relaxed);
        cell->value = v;
        cell->seq.store(pos + 1, std::memory_order_seq_cst);
        usize const d = shared_->consumer.dequeue.load(std::memory_order_seq_cst);
        return d == pos ? PushResult::pushed_was_empty : PushResult::pushed;
    }

    // --- consumer thread only ---------------------------------------------

    [[nodiscard]] bool try_pop(T& out) noexcept
    {
        Consumer& c = shared_->consumer;
        usize const pos = c.dequeue.load(std::memory_order_relaxed);
        Cell& cell = cells_[pos & mask_];
        if (cell.seq.load(std::memory_order_acquire) != pos + 1) {
            return false; // empty, or the producer of this cell has not published yet
        }
        out = cell.value;
        cell.seq.store(pos + mask_ + 1, std::memory_order_release);
        c.dequeue.store(pos + 1, std::memory_order_relaxed);
        return true;
    }

    // Pops up to out.size() elements; stops at the first unpublished cell.
    [[nodiscard]] usize pop_batch(std::span<T> out) noexcept
    {
        Consumer& c = shared_->consumer;
        usize const start = c.dequeue.load(std::memory_order_relaxed);
        usize n = 0;
        while (n < out.size()) {
            usize const pos = start + n;
            Cell& cell = cells_[pos & mask_];
            if (cell.seq.load(std::memory_order_acquire) != pos + 1) {
                break;
            }
            out[n] = cell.value;
            cell.seq.store(pos + mask_ + 1, std::memory_order_release);
            ++n;
        }
        if (n > 0) {
            c.dequeue.store(start + n, std::memory_order_relaxed);
        }
        return n;
    }

    // True if the next cell is not published, checked so that a producer's
    // concurrent try_push_notify of that cell either is seen here or
    // reports pushed_was_empty. Call before sleeping; costs one locked
    // instruction.
    [[nodiscard]] bool empty_before_sleep() noexcept
    {
        Consumer& c = shared_->consumer;
        // An RMW, not a fence: GCC rejects fences under TSan (decision 0020).
        usize const pos = c.dequeue.fetch_add(0, std::memory_order_seq_cst);
        return cells_[pos & mask_].seq.load(std::memory_order_seq_cst) != pos + 1;
    }

private:
    struct Cell {
        std::atomic<usize> seq{0}; // pos when free, pos + 1 when published
        T value{};
    };
    struct alignas(cache_line) Producers {
        std::atomic<usize> enqueue{0}; // CAS by any producer
    };
    struct alignas(cache_line) Consumer {
        std::atomic<usize> dequeue{0}; // written by the consumer, read by notify pushes
    };
    struct Shared {
        Producers producers;
        Consumer consumer;
    };

    MpscRing(std::unique_ptr<Shared> shared,
             std::unique_ptr<Cell[]> cells, // NOLINT(*-avoid-c-arrays)
             usize cap) noexcept
        : shared_(std::move(shared))
        , cells_(std::move(cells))
        , mask_(cap - 1)
    {
    }

    // Claims the next free cell for this producer, or returns nullptr if
    // the ring is full.
    [[nodiscard]] Cell* claim() noexcept
    {
        std::atomic<usize>& enqueue = shared_->producers.enqueue;
        usize pos = enqueue.load(std::memory_order_relaxed);
        for (;;) {
            Cell& cell = cells_[pos & mask_];
            usize const seq = cell.seq.load(std::memory_order_acquire);
            auto const diff = static_cast<std::ptrdiff_t>(seq - pos);
            if (diff == 0) {
                if (enqueue.compare_exchange_weak(pos, pos + 1, std::memory_order_relaxed)) {
                    return &cell;
                }
            } else if (diff < 0) {
                return nullptr; // the consumer has not freed this cell: full
            } else {
                pos = enqueue.load(std::memory_order_relaxed);
            }
        }
    }

    std::unique_ptr<Shared> shared_;
    std::unique_ptr<Cell[]> cells_; // NOLINT(*-avoid-c-arrays)
    usize mask_;
};

} // namespace styx::rt
