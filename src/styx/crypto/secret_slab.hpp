#pragma once

// A fixed-capacity slab of equal-sized slots in locked memory (feature 1
// §4.3): sized once at startup, never grown. When it is full, `acquire`
// fails and the caller (a handshake) fails cleanly; there is no allocation
// on demand (invariant 9).
//
// Slots are whole cache lines (64 bytes) and start on a cache-line
// boundary, so objects with alignas(64) members fit and two slots never
// share a line. `release` zeroizes the slot with a non-elidable zeroize
// before returning it to the free list (invariant 6); callers release only
// once no thread can still be using the object (for keypairs: in the RCU
// callback, §4.3).
//
// The free list is a Treiber stack with a 32-bit version tag in the head
// word against ABA, so `acquire` and `release` are lock-free and may be
// called from any thread (the handshake thread allocates; RCU callbacks free).

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/locked_memory.hpp"

#include <atomic>
#include <expected>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace styx::crypto {

class SecretSlab {
public:
    static constexpr usize line = 64;

    [[nodiscard]] static std::expected<SecretSlab, LockedMemoryError> create(usize object_size,
                                                                             usize slots) noexcept;

    // Bytes asked of LockedRegion by create(object_size, slots), before
    // rounding to pages (LockedRegion::rounded_size).
    [[nodiscard]] static constexpr usize region_bytes(usize object_size, usize slots) noexcept
    {
        return (object_size + line - 1) / line * line * slots;
    }

    [[nodiscard]] std::optional<u32> acquire() noexcept;
    void release(u32 slot) noexcept;

    // On the data path (a keypair lookup per packet): reads only fields that
    // no thread writes after construction.
    [[nodiscard]] std::span<u8> slot_bytes(u32 slot) const noexcept
    {
        STYX_ASSERT(slot < slots_);
        return region_.bytes().subspan(slot * slot_size_, slot_size_);
    }
    [[nodiscard]] u32 slot_of(void const* p) const noexcept;

    [[nodiscard]] usize slot_size() const noexcept { return slot_size_; }
    [[nodiscard]] usize capacity() const noexcept { return slots_; }
    [[nodiscard]] usize in_use() const noexcept
    {
        return state_->in_use.load(std::memory_order_relaxed);
    }

private:
    // Written by every acquiring and releasing thread; on the heap so the
    // slab can move, and on cache lines of their own so that writes here do
    // not evict the read-only fields above from the data path's cache. The
    // padding the alignment adds is the point.
    struct State { // NOLINT(clang-analyzer-optin.performance.Padding): see above
        std::vector<std::atomic<u32>> next;   // free-list links: slot + 1, 0 = end
        alignas(64) std::atomic<u64> head{0}; // tag << 32 | (slot + 1)
        alignas(64) std::atomic<usize> in_use{0};
    };

    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters): private, one caller (create)
    SecretSlab(LockedRegion region, usize slot_size, usize slots,
               std::unique_ptr<State> state) noexcept
        : region_(std::move(region))
        , slot_size_(slot_size)
        , slots_(slots)
        , state_(std::move(state))
    {
    }

    LockedRegion region_;
    usize slot_size_ = 0;
    usize slots_ = 0;
    std::unique_ptr<State> state_;
};

// A SecretSlab of T, constructed in place.
template <class T>
class ObjectSlab {
    static_assert(alignof(T) <= SecretSlab::line);

public:
    [[nodiscard]] static constexpr usize region_bytes(usize count) noexcept
    {
        return SecretSlab::region_bytes(sizeof(T), count);
    }

    [[nodiscard]] static std::expected<ObjectSlab, LockedMemoryError> create(usize count) noexcept
    {
        auto s = SecretSlab::create(sizeof(T), count);
        if (!s) {
            return std::unexpected(s.error());
        }
        return ObjectSlab(std::move(*s));
    }

    // nullptr when the slab is full.
    template <class... Args>
    [[nodiscard]] T* make(Args&&... args) noexcept
    {
        auto const slot = slab_.acquire();
        if (!slot) {
            return nullptr;
        }
        // The slab owns the memory; destroy() ends the object's life.
        // NOLINTNEXTLINE(cppcoreguidelines-owning-memory)
        return ::new (static_cast<void*>(slab_.slot_bytes(*slot).data()))
            T(std::forward<Args>(args)...);
    }

    // Runs ~T, then zeroizes the slot and frees it.
    void destroy(T* p) noexcept
    {
        u32 const slot = slab_.slot_of(p);
        p->~T();
        slab_.release(slot);
    }

    [[nodiscard]] T* at(u32 slot) const noexcept
    {
        // The slot holds a T that make() constructed there.
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        return std::launder(reinterpret_cast<T*>(slab_.slot_bytes(slot).data()));
    }
    [[nodiscard]] u32 slot_of(T const* p) const noexcept { return slab_.slot_of(p); }
    [[nodiscard]] usize in_use() const noexcept { return slab_.in_use(); }
    [[nodiscard]] usize capacity() const noexcept { return slab_.capacity(); }

private:
    explicit ObjectSlab(SecretSlab s) noexcept
        : slab_(std::move(s))
    {
    }
    SecretSlab slab_;
};

} // namespace styx::crypto
