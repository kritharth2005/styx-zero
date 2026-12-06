#pragma once

// A worker's packet buffer pool (feature 2 §5).
//
// Two size classes, each one PacketMemory region (2 MiB-aligned, huge
// pages, excluded from core dumps, populated by the owner thread) cut into
// fixed strides. A buffer is named by a BufId; passing a buffer on means
// passing its BufId, and it has exactly one owner at a time: a thread, a
// ring or the kernel (§5.2).
//
// Cost model, owner thread, release build:
//   alloc  pop from a local LIFO stack (no atomics): two loads, one store,
//          one predictable branch for "stack empty". LIFO hands back the
//          buffer freed last, whose lines are most likely still in cache.
//   free   push onto that stack, plus a bounds compare (STYX_ASSERT).
//   free_remote (another thread)  one MPSC notify push into the pool's
//          return ring; the owner drains the ring in batches of
//          refill_batch only when its stack is empty.
//   bytes / meta  a multiply and an add; a compare of the worker and slot
//          fields (STYX_ASSERT) so a foreign or corrupt BufId aborts.
//   alloc_bytes  alloc and bytes in one: the class and slot are resolved
//          once, for a caller that keeps the address beside the BufId.
//
// Debug, ASan and TSan builds (STYX_POOL_CHECKS) also carry a generation
// in every BufId and check it on every access, so a use after free, a
// double free or a stale BufId aborts; they check that alloc and free run
// on the owner thread. ASan builds (STYX_POOL_POISONING) poison a buffer's
// bytes while it is free.

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"
#include "styx/os/error.hpp"
#include "styx/os/memory.hpp"
#include "styx/rt/mpsc_ring.hpp"
#include "styx/rt/push_result.hpp"

#include <array>
#include <atomic>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <thread>
#include <utility>

#if !defined(STYX_POOL_CHECKS)
#error "STYX_POOL_CHECKS is set by src/styx/rt/CMakeLists.txt"
#endif

// NOLINTBEGIN(cppcoreguidelines-macro-usage): selects whole code paths (#if)
#if defined(__SANITIZE_ADDRESS__)
#define STYX_POOL_POISONING 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define STYX_POOL_POISONING 1
#endif
#endif
#ifndef STYX_POOL_POISONING
#define STYX_POOL_POISONING 0
#endif
// NOLINTEND(cppcoreguidelines-macro-usage)

#if STYX_POOL_POISONING
#include <sanitizer/asan_interface.h>
#endif

namespace styx::rt {

enum class SizeClass : u8 {
    small = 0, // single packets, handshake replies, keepalives
    large = 1, // super-packets (feature 4)
};
inline constexpr usize size_class_count = 2;

// §5.1. The headroom is the same in both classes: it covers the 16-byte
// data header and the 12-byte virtio-net header, so encryption stays in
// place, and keeps the payload cache-line aligned.
inline constexpr u32 headroom = 256;

inline constexpr usize large_stride = usize{68} * 1024; // 256 + 64 KiB + 3,840 tailroom
inline constexpr usize small_stride = usize{2} * 1024;

[[nodiscard]] constexpr usize stride(SizeClass c) noexcept
{
    return c == SizeClass::large ? large_stride : small_stride;
}

// Buffer counts per worker (§5.1; config values).
struct PoolConfig {
    u32 small_count = 1024;
    u32 large_count = 64;
};

// BufId bit layout (u32): bit 31 class, bits 24-30 worker, bits 0-23 slot.
// Seven worker bits cover W <= 64 (A3) with room to spare; 24 slot bits
// allow 16 M buffers per class.
inline constexpr u32 max_pool_workers = 128;
inline constexpr u32 max_pool_slots = u32{1} << 24;

namespace detail {
inline constexpr u32 class_shift = 31;
inline constexpr u32 worker_shift = 24;
inline constexpr u32 worker_mask = max_pool_workers - 1;
inline constexpr u32 slot_mask = max_pool_slots - 1;
} // namespace detail

class BufId {
public:
    BufId() noexcept = default;

    [[nodiscard]] SizeClass size_class() const noexcept
    {
        return static_cast<SizeClass>(packed_ >> detail::class_shift);
    }
    [[nodiscard]] u32 worker() const noexcept
    {
        return (packed_ >> detail::worker_shift) & detail::worker_mask;
    }
    [[nodiscard]] u32 slot() const noexcept { return packed_ & detail::slot_mask; }

private:
    friend class BufferPool;
    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters): private, one caller (alloc)
    BufId(SizeClass c, u32 worker, u32 slot, [[maybe_unused]] u32 generation) noexcept
        : packed_((static_cast<u32>(c) << detail::class_shift) | (worker << detail::worker_shift) |
                  slot)
#if STYX_POOL_CHECKS
        , generation_(generation)
#endif
    {
    }

    u32 packed_ = 0;
#if STYX_POOL_CHECKS
    u32 generation_ = 0; // odd: the allocation this id names
#endif
};

// Per-buffer metadata, kept in an array beside the buffers (§5.1) so a
// scan of metadata does not pull payload lines into cache.
struct BufMeta {
    u32 offset = 0;       // first byte of the packet within the buffer
    u32 length = 0;       // bytes from offset
    u32 peer = 0;         // PeerId, when known
    u16 segment_size = 0; // GSO segment size (feature 4), 0 if one packet
    u16 flags = 0;
};
static_assert(sizeof(BufMeta) == 16);

// What alloc_bytes returns: the buffer and its whole memory (headroom,
// payload and tailroom), the span bytes(id) would give.
struct Allocated {
    BufId id;
    std::span<u8> bytes;
};

class BufferPool {
public:
    // Return-ring buffers taken per refill of an empty stack.
    static constexpr usize refill_batch = 64;

    // Builds the pool for worker `worker` (< max_pool_workers). Call it on
    // the owner thread: that thread faults the memory in (NUMA first
    // touch) and, in checked builds, becomes the only thread allowed to
    // alloc and free. Counts must be in [1, max_pool_slots).
    [[nodiscard]] static std::expected<BufferPool, os::Error>
    create(u32 worker, PoolConfig const& cfg) noexcept;

    // --- owner thread only --------------------------------------------------

    // A buffer of class `c`, or nothing if the class is exhausted (counted;
    // the caller applies backpressure, §5.3).
    [[nodiscard]] std::optional<BufId> alloc(SizeClass c) noexcept
    {
        check_owner();
        Class& k = cls(c);
        if (k.top == 0 && !refill(k)) [[unlikely]] {
            note_exhausted(c);
            return std::nullopt;
        }
        u32 const slot = k.stack[--k.top];
        u32 gen = 0;
#if STYX_POOL_CHECKS
        STYX_ASSERT((k.generation[slot] & 1U) == 0);
        gen = ++k.generation[slot];
#endif
#if STYX_POOL_POISONING
        std::span<u8> const b = slot_bytes(k, slot);
        ASAN_UNPOISON_MEMORY_REGION(b.data(), b.size());
#endif
        return BufId(c, worker_, slot, gen);
    }

    // alloc(c) and bytes() of its result, with one lookup (decision 0027).
    [[nodiscard]] std::optional<Allocated> alloc_bytes(SizeClass c) noexcept
    {
        auto const id = alloc(c);
        if (!id) [[unlikely]] {
            return std::nullopt;
        }
        return Allocated{.id = *id, .bytes = slot_bytes(cls(c), id->slot())};
    }

    void free(BufId id) noexcept
    {
        check_owner();
        Class& k = checked(id);
        mark_free(k, id);
        STYX_ASSERT(k.top < k.count);
        k.stack[k.top++] = id.slot();
    }

    // Takes every buffer other threads have returned.
    void reclaim() noexcept;

    // Before the owner sleeps with a source paused for lack of buffers
    // (§5.3): announces the wait on both return rings, then returns true if
    // nothing has been returned since the last drain. After it returns
    // true, the next free_remote of either class reports a wakeup.
    [[nodiscard]] bool nothing_returned_before_sleep() noexcept
    {
        check_owner();
        bool const small_empty = returns(cls(SizeClass::small)).empty_before_sleep();
        bool const large_empty = returns(cls(SizeClass::large)).empty_before_sleep();
        return small_empty && large_empty;
    }

    // Buffers of class `c` on the local stack (not counting returns not
    // yet drained).
    [[nodiscard]] u32 available(SizeClass c) const noexcept { return cls(c).top; }

    // --- any thread that owns the buffer -------------------------------------

    // Frees a buffer from a thread other than the owner. Returns true if
    // the owner drained its returns and announced it was going to sleep
    // (nothing_returned_before_sleep), so it may be paused waiting for
    // buffers (§5.3) and its doorbell must be rung.
    [[nodiscard]] bool free_remote(BufId id) noexcept
    {
        Class& k = checked(id);
        mark_free(k, id);
        PushResult const r = returns(k).try_push_notify(id);
        // The ring holds every buffer of the class: full means a double
        // free (or a corrupt id) in a build without generations.
        STYX_ASSERT(r != PushResult::full);
        return r == PushResult::pushed_wake;
    }

    // The whole buffer: headroom, payload and tailroom.
    [[nodiscard]] std::span<u8> bytes(BufId id) noexcept
    {
        return slot_bytes(checked(id), id.slot());
    }

    [[nodiscard]] BufMeta& meta(BufId id) noexcept { return checked(id).meta[id.slot()]; }

    // --- any thread -----------------------------------------------------------

    // How many times alloc(c) found the class empty. Relaxed; for counters.
    [[nodiscard]] u64 exhausted(SizeClass c) const noexcept
    {
        return exhausted_counter(c).load(std::memory_order_relaxed);
    }

private:
    struct Class {
        std::span<u8> region; // all of mem
        usize stride = 0;
        u32 count = 0;
        u32 top = 0;                     // owner-only: entries on stack
        std::unique_ptr<u32[]> stack;    // NOLINT(*-avoid-c-arrays): owner-only LIFO of free slots
        std::unique_ptr<BufMeta[]> meta; // NOLINT(*-avoid-c-arrays): written by the buffer's owner
#if STYX_POOL_CHECKS
        // Per slot: even while free, odd while allocated. Written by the
        // buffer's owner (alloc, free, free_remote), so a hand-off through a
        // ring orders every write before the next owner's read.
        std::unique_ptr<u32[]> generation; // NOLINT(*-avoid-c-arrays)
#endif
        std::optional<MpscRing<BufId>> returns; // any thread pushes; owner pops
        os::PacketMemory mem;
    };
    // Written by the owner only (on exhaustion), read by anyone; a whole
    // cache line, so readers do not pull in the owner's hot fields.
    struct alignas(cache_line) Counters {
        std::array<std::atomic<u64>, size_class_count> exhausted{};
    };
    static_assert(sizeof(Counters) == cache_line);
    struct State {
        Counters counters;
        std::array<Class, size_class_count> classes;
    };

    BufferPool(u32 worker, std::unique_ptr<State> state) noexcept
        : state_(std::move(state))
        , worker_(worker)
    {
    }

    [[nodiscard]] Class& cls(SizeClass c) noexcept
    {
        return c == SizeClass::large ? std::get<1>(state_->classes) : std::get<0>(state_->classes);
    }
    [[nodiscard]] Class const& cls(SizeClass c) const noexcept
    {
        return c == SizeClass::large ? std::get<1>(state_->classes) : std::get<0>(state_->classes);
    }
    [[nodiscard]] std::atomic<u64>& exhausted_counter(SizeClass c) const noexcept
    {
        return c == SizeClass::large ? std::get<1>(state_->counters.exhausted)
                                     : std::get<0>(state_->counters.exhausted);
    }
    [[nodiscard]] static std::span<u8> slot_bytes(Class const& k, u32 slot) noexcept
    {
        return k.region.subspan(usize{slot} * k.stride, k.stride);
    }
    [[nodiscard]] static MpscRing<BufId>& returns(Class& k) noexcept
    {
        STYX_ASSERT(k.returns.has_value());
        return *k.returns;
    }

    // The class of a BufId this pool issued; aborts on a foreign or
    // out-of-range id and, in checked builds, on a stale one.
    [[nodiscard]] Class& checked(BufId id) noexcept
    {
        STYX_ASSERT(id.worker() == worker_);
        Class& k = cls(id.size_class());
        STYX_ASSERT(id.slot() < k.count);
#if STYX_POOL_CHECKS
        STYX_ASSERT(k.generation[id.slot()] == id.generation_);
#endif
        return k;
    }

    static void mark_free([[maybe_unused]] Class& k, [[maybe_unused]] BufId id) noexcept
    {
#if STYX_POOL_CHECKS
        ++k.generation[id.slot()]; // odd -> even
#endif
#if STYX_POOL_POISONING
        std::span<u8> const b = slot_bytes(k, id.slot());
        ASAN_POISON_MEMORY_REGION(b.data(), b.size());
#endif
    }

    void check_owner() const noexcept
    {
#if STYX_POOL_CHECKS
        STYX_ASSERT(std::this_thread::get_id() == owner_);
#endif
    }

    // Moves up to refill_batch returned buffers onto the empty stack.
    // Returns whether any came back.
    bool refill(Class& k) noexcept;
    void note_exhausted(SizeClass c) noexcept;

    std::unique_ptr<State> state_;
    u32 worker_ = 0;
#if STYX_POOL_CHECKS
    std::thread::id owner_ = std::this_thread::get_id();
#endif
};

} // namespace styx::rt
