#pragma once

// Fixed-capacity Chase-Lev work-stealing deque (Feature 5 §4), after Lê, Pop,
// Cohen and Zappa Nardelli (PPoPP 2013), minus resizing. Their two seq_cst fences
// become seq_cst accesses: same cost on x86, and TSan models them (fences it does not).
// The owner pushes and takes at the bottom; thieves steal at the top with one CAS.
// Elements are small handles (an InflightTable slot), so every cell is an atomic
// and a thief that loses its CAS never reads a torn or reused value.

#include "styx/core/types.hpp"

#include <atomic>
#include <bit>
#include <memory>
#include <new>
#include <optional>
#include <type_traits>

namespace styx::engine {

template <typename T>
    requires std::is_trivially_copyable_v<T> && std::atomic<T>::is_always_lock_free
class WsDeque {
public:
    // Capacity is `min_capacity` rounded up to a power of two. Empty if
    // allocation fails.
    [[nodiscard]] static std::optional<WsDeque> create(usize min_capacity) noexcept
    {
        constexpr usize max_capacity = usize{1} << 30U;
        if (min_capacity == 0 || min_capacity > max_capacity) {
            return std::nullopt;
        }
        usize const cap = std::bit_ceil(min_capacity);
        std::unique_ptr<Shared> shared(new (std::nothrow) Shared{});
        // NOLINTNEXTLINE(*-avoid-c-arrays): sized once, at startup
        std::unique_ptr<std::atomic<T>[]> cells(new (std::nothrow) std::atomic<T>[cap]);
        if (!shared || !cells) {
            return std::nullopt;
        }
        return WsDeque(std::move(shared), std::move(cells), cap);
    }

    [[nodiscard]] usize capacity() const noexcept { return static_cast<usize>(mask_) + 1; }

    // --- owner thread only ---------------------------------------------------

    // False when full: the caller runs the job itself (§3).
    [[nodiscard]] bool push(T v) noexcept
    {
        i64 const b = shared_->bottom.load(std::memory_order_relaxed);
        i64 const t = shared_->top.load(std::memory_order_acquire);
        if (b - t > mask_) {
            return false;
        }
        cells_[static_cast<usize>(b & mask_)].store(v, std::memory_order_relaxed);
        // Release, not the paper's fence: TSan sees it.
        shared_->bottom.store(b + 1, std::memory_order_release);
        return true;
    }

    // The newest element, or empty. A CAS only when one element is left.
    [[nodiscard]] std::optional<T> take() noexcept
    {
        i64 const b = shared_->bottom.load(std::memory_order_relaxed) - 1;
        shared_->bottom.store(b, std::memory_order_seq_cst);
        i64 t = shared_->top.load(std::memory_order_seq_cst);
        if (t > b) {
            shared_->bottom.store(b + 1, std::memory_order_relaxed);
            return std::nullopt;
        }
        T const v = cells_[static_cast<usize>(b & mask_)].load(std::memory_order_relaxed);
        if (t == b) {
            bool const won = shared_->top.compare_exchange_strong(
                t, t + 1, std::memory_order_seq_cst, std::memory_order_relaxed);
            shared_->bottom.store(b + 1, std::memory_order_relaxed);
            if (!won) {
                return std::nullopt;
            }
        }
        return v;
    }

    // --- any thread ------------------------------------------------------------

    enum class Steal : u8 { taken, empty, lost };

    // The oldest element. `lost`: another thread took it first; try elsewhere.
    [[nodiscard]] Steal steal(T& out) noexcept
    {
        i64 t = shared_->top.load(std::memory_order_seq_cst);
        i64 const b = shared_->bottom.load(std::memory_order_seq_cst);
        if (t >= b) {
            return Steal::empty;
        }
        T const v = cells_[static_cast<usize>(t & mask_)].load(std::memory_order_relaxed);
        if (!shared_->top.compare_exchange_strong(t, t + 1, std::memory_order_seq_cst,
                                                  std::memory_order_relaxed)) {
            return Steal::lost;
        }
        out = v;
        return Steal::taken;
    }

    // Empty, in the seq_cst order with the owner's take() (a helper deciding
    // whether its job was the last one, before it checks whether the owner sleeps).
    [[nodiscard]] bool empty_seq_cst() const noexcept
    {
        return shared_->top.load(std::memory_order_seq_cst) >=
               shared_->bottom.load(std::memory_order_seq_cst);
    }

    // Steals so far plus the owner's last-element takes; orders nothing.
    [[nodiscard]] i64 top_snapshot() const noexcept
    {
        return shared_->top.load(std::memory_order_relaxed);
    }

    // Jobs waiting, as the owner sees them; orders nothing.
    [[nodiscard]] usize approx_size() const noexcept
    {
        i64 const d = shared_->bottom.load(std::memory_order_relaxed) -
                      shared_->top.load(std::memory_order_relaxed);
        return d > 0 ? static_cast<usize>(d) : 0;
    }

    // A snapshot for observers; orders nothing.
    [[nodiscard]] bool looks_empty() const noexcept
    {
        return shared_->top.load(std::memory_order_relaxed) >=
               shared_->bottom.load(std::memory_order_relaxed);
    }

private:
    // top: written by thieves and the owner's last-element CAS; bottom: owner only.
    struct Shared {
        alignas(64) std::atomic<i64> top{0};
        alignas(64) std::atomic<i64> bottom{0};
    };
    static_assert(std::atomic<i64>::is_always_lock_free);

    // NOLINTNEXTLINE(*-avoid-c-arrays)
    WsDeque(std::unique_ptr<Shared> shared, std::unique_ptr<std::atomic<T>[]> cells,
            usize cap) noexcept
        : shared_(std::move(shared))
        , cells_(std::move(cells))
        , mask_(static_cast<i64>(cap) - 1)
    {
    }

    std::unique_ptr<Shared> shared_;
    std::unique_ptr<std::atomic<T>[]> cells_; // NOLINT(*-avoid-c-arrays)
    i64 mask_;
};

} // namespace styx::engine
