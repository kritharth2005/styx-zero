#pragma once

// Bounded single-producer, single-consumer ring (feature 2 §2).
//
// Layout: the producer's index and its cached copy of the consumer's index
// share one cache line; the consumer's index and its cached copy of the
// producer's index share another. An uncontended push or pop touches only
// its own line and the element, and reads the other side's line only when
// its cached index says the ring is full (push) or empty (pop): once per
// `capacity` operations in steady streaming, not once per operation.
//
// Two pushes:
//   try_push         a release store of the index. Plain mov on x86-64.
//   try_push_notify  a sequentially consistent store (xchg on x86-64, about
//                    20 cycles) and a load of the position the consumer
//                    announced before it last slept, to report whether the
//                    consumer is waiting for this element (doorbell.hpp
//                    explains why that needs the store-load order). The
//                    announcement is written only before sleeping, so its
//                    line does not move on every pop.
// Elements are trivially copyable and copied in and out; capacity is a
// power of two. Storage is allocated once, by create(), at startup.

#include "styx/core/types.hpp"
#include "styx/rt/push_result.hpp"

#include <atomic>
#include <bit>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <type_traits>

namespace styx::rt {

template <typename T>
    requires std::is_trivially_copyable_v<T> && std::is_default_constructible_v<T>
class SpscRing {
public:
    // Capacity is `min_capacity` rounded up to a power of two (at least 2).
    // Empty if allocation fails.
    [[nodiscard]] static std::optional<SpscRing> create(usize min_capacity) noexcept
    {
        if (min_capacity > (usize{1} << (8 * sizeof(usize) - 2))) {
            return std::nullopt;
        }
        usize const cap = std::bit_ceil(min_capacity < 2 ? usize{2} : min_capacity);
        std::unique_ptr<Shared> shared(new (std::nothrow) Shared{});
        std::unique_ptr<T[]> cells(new (std::nothrow) T[cap]); // NOLINT(*-avoid-c-arrays)
        if (!shared || !cells) {
            return std::nullopt;
        }
        return SpscRing(std::move(shared), std::move(cells), cap);
    }

    [[nodiscard]] usize capacity() const noexcept { return mask_ + 1; }

    // --- any thread ---------------------------------------------------------

    // A snapshot: true if an element was pushed and not yet popped when the
    // two indices were read. For observers such as the liveness check
    // (feature 2 §8.3); it orders nothing.
    [[nodiscard]] bool has_pending() const noexcept
    {
        usize const t = shared_->consumer.tail.load(std::memory_order_relaxed);
        return shared_->producer.head.load(std::memory_order_relaxed) != t;
    }

    // --- producer thread only ---------------------------------------------

    [[nodiscard]] bool try_push(T const& v) noexcept
    {
        Producer& p = shared_->producer;
        usize const h = p.head.load(std::memory_order_relaxed);
        if (!has_room(p, h)) {
            return false;
        }
        cells_[h & mask_] = v;
        p.head.store(h + 1, std::memory_order_release);
        return true;
    }

    [[nodiscard]] PushResult try_push_notify(T const& v) noexcept
    {
        Producer& p = shared_->producer;
        usize const h = p.head.load(std::memory_order_relaxed);
        if (!has_room(p, h)) {
            return PushResult::full;
        }
        cells_[h & mask_] = v;
        p.head.store(h + 1, std::memory_order_seq_cst);
        usize const w = shared_->waiting.pos.load(std::memory_order_seq_cst);
        return w == h ? PushResult::pushed_wake : PushResult::pushed;
    }

    // --- consumer thread only ---------------------------------------------

    [[nodiscard]] bool try_pop(T& out) noexcept
    {
        Consumer& c = shared_->consumer;
        usize const t = c.tail.load(std::memory_order_relaxed);
        if (t == c.cached_head) {
            c.cached_head = shared_->producer.head.load(std::memory_order_acquire);
            if (t == c.cached_head) {
                return false;
            }
        }
        out = cells_[t & mask_];
        c.tail.store(t + 1, std::memory_order_release);
        return true;
    }

    // Pops up to out.size() elements with one index store. Returns how many.
    [[nodiscard]] usize pop_batch(std::span<T> out) noexcept
    {
        Consumer& c = shared_->consumer;
        usize const t = c.tail.load(std::memory_order_relaxed);
        if (c.cached_head - t < out.size()) {
            c.cached_head = shared_->producer.head.load(std::memory_order_acquire);
        }
        usize const avail = c.cached_head - t;
        usize const n = avail < out.size() ? avail : out.size();
        for (usize i = 0; i < n; ++i) {
            out[i] = cells_[(t + i) & mask_];
        }
        if (n > 0) {
            c.tail.store(t + n, std::memory_order_release);
        }
        return n;
    }

    // Announces that the consumer is about to sleep waiting for its next
    // element, then returns true if the ring is still empty. A producer's
    // concurrent try_push_notify either is seen here or reports pushed_wake
    // (a Dekker pair of sequentially consistent stores and loads). Call
    // before sleeping; costs one xchg.
    [[nodiscard]] bool empty_before_sleep() noexcept
    {
        Consumer& c = shared_->consumer;
        usize const t = c.tail.load(std::memory_order_relaxed);
        shared_->waiting.pos.store(t, std::memory_order_seq_cst);
        c.cached_head = shared_->producer.head.load(std::memory_order_seq_cst);
        return t == c.cached_head;
    }

private:
    // Each index is written by one thread only.
    struct alignas(cache_line) Producer {
        std::atomic<usize> head{0}; // written by the producer
        usize cached_tail = 0;      // producer-local
    };
    struct alignas(cache_line) Consumer {
        std::atomic<usize> tail{0}; // written by the consumer
        usize cached_head = 0;      // consumer-local
    };
    struct alignas(cache_line) Waiting {
        // The consumer's position when it last prepared to sleep; written by
        // the consumer only then, read by notify pushes. Starts at 0: a new
        // ring's consumer counts as waiting for the first element.
        std::atomic<usize> pos{0};
    };
    struct Shared {
        Producer producer;
        Consumer consumer;
        Waiting waiting;
    };

    SpscRing(std::unique_ptr<Shared> shared,
             std::unique_ptr<T[]> cells, // NOLINT(*-avoid-c-arrays)
             usize cap) noexcept
        : shared_(std::move(shared))
        , cells_(std::move(cells))
        , mask_(cap - 1)
    {
    }

    [[nodiscard]] bool has_room(Producer& p, usize h) const noexcept
    {
        if (h - p.cached_tail <= mask_) {
            return true;
        }
        p.cached_tail = shared_->consumer.tail.load(std::memory_order_acquire);
        return h - p.cached_tail <= mask_;
    }

    std::unique_ptr<Shared> shared_;
    std::unique_ptr<T[]> cells_; // NOLINT(*-avoid-c-arrays)
    usize mask_;
};

} // namespace styx::rt
