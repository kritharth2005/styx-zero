#pragma once

// A fixed-capacity array of T in one LockedRegion (feature 1 §4.3): mlocked,
// MADV_DONTDUMP, sized once at creation and never grown. For secrets that
// live as long as their owner (the engine's static key, per-peer PSKs and
// pending handshakes), where SecretSlab's free list is not needed.
//
// Elements are constructed in place by emplace_back and destroyed, last
// first, with the array; the region is then zeroized with a non-elidable
// zeroize before it is unmapped (invariant 6). Moving the array moves the
// mapping, not the elements: their addresses never change.
//
// Not thread-safe; the owner's thread only.

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/locked_memory.hpp"

#include <expected>
#include <new>
#include <utility>

namespace styx::crypto {

template <class T>
class LockedArray {
    static_assert(alignof(T) <= 64, "the region is page-aligned; elements are packed");

public:
    // Bytes asked of LockedRegion for `capacity` elements, before rounding
    // to pages (LockedRegion::rounded_size).
    [[nodiscard]] static constexpr usize bytes_for(usize capacity) noexcept
    {
        return capacity * sizeof(T);
    }

    [[nodiscard]] static std::expected<LockedArray, LockedMemoryError>
    create(usize capacity) noexcept
    {
        STYX_ASSERT(capacity > 0);
        auto region = LockedRegion::create(bytes_for(capacity));
        if (!region) {
            return std::unexpected(region.error());
        }
        return LockedArray(std::move(*region), capacity);
    }

    LockedArray() = default;
    ~LockedArray() { clear(); }
    LockedArray(LockedArray const&) = delete;
    LockedArray& operator=(LockedArray const&) = delete;
    LockedArray(LockedArray&& other) noexcept
        : region_(std::move(other.region_))
        , capacity_(std::exchange(other.capacity_, 0))
        , size_(std::exchange(other.size_, 0))
    {
    }
    LockedArray& operator=(LockedArray&& other) noexcept
    {
        if (this != &other) {
            clear();
            region_ = std::move(other.region_);
            capacity_ = std::exchange(other.capacity_, 0);
            size_ = std::exchange(other.size_, 0);
        }
        return *this;
    }

    // Asserts that there is room: the capacity is the caller's contract.
    template <class... Args>
    T& emplace_back(Args&&... args) noexcept
    {
        STYX_ASSERT(size_ < capacity_);
        // The region owns the memory; clear() ends the object's life.
        // NOLINTNEXTLINE(cppcoreguidelines-owning-memory)
        T* const p = ::new (static_cast<void*>(raw(size_))) T(std::forward<Args>(args)...);
        ++size_;
        return *p;
    }

    // Destroys element i and builds a new one in its place (Feature 5 §6.3).
    template <class... Args>
    T& replace(usize i, Args&&... args) noexcept
    {
        STYX_ASSERT(i < size_);
        element(i)->~T();
        // NOLINTNEXTLINE(cppcoreguidelines-owning-memory): as emplace_back
        return *::new (static_cast<void*>(raw(i))) T(std::forward<Args>(args)...);
    }

    // Destroys the last element; its bytes stay in the region until the
    // next emplace_back overwrites them or the region is unmapped, so callers
    // wipe secrets first (as every Secret's destructor does).
    void pop_back() noexcept
    {
        STYX_ASSERT(size_ > 0);
        --size_;
        element(size_)->~T();
    }

    [[nodiscard]] T& operator[](usize i) noexcept
    {
        STYX_ASSERT(i < size_);
        return *element(i);
    }
    [[nodiscard]] T const& operator[](usize i) const noexcept
    {
        STYX_ASSERT(i < size_);
        return *element(i);
    }

    [[nodiscard]] usize size() const noexcept { return size_; }
    [[nodiscard]] usize capacity() const noexcept { return capacity_; }

private:
    LockedArray(LockedRegion region, usize capacity) noexcept
        : region_(std::move(region))
        , capacity_(capacity)
    {
    }

    [[nodiscard]] u8* raw(usize i) const noexcept
    {
        return region_.bytes().subspan(i * sizeof(T), sizeof(T)).data();
    }
    [[nodiscard]] T* element(usize i) const noexcept
    {
        // Element i was constructed at this address by emplace_back.
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        return std::launder(reinterpret_cast<T*>(raw(i)));
    }

    void clear() noexcept
    {
        while (size_ > 0) {
            --size_;
            element(size_)->~T();
        }
    }

    LockedRegion region_;
    usize capacity_ = 0;
    usize size_ = 0;
};

} // namespace styx::crypto
