#pragma once

// A single-writer sequence lock for a small trivially copyable value
// (feature 2 §7: a peer's endpoint, a 28-byte sockaddr_in6, written only by
// the owner worker when the peer roams and read by any thread).
//
// The value lives in ceil(sizeof(T) / 8) atomic 64-bit words next to an
// atomic 32-bit sequence number. Readers never write shared memory, so they
// do not contend with each other or with the writer's cache line except
// when it changes; nothing allocates.
//
// Ordering (decision 0020; per-word acquire/release instead of fences,
// because GCC rejects fences under TSan):
//   writer: seq := odd (relaxed); each word stored with release;
//           seq := even (release).
//   reader: s1 := seq (acquire); each word loaded with acquire;
//           s2 := seq (relaxed); retry if s1 is odd or s1 != s2.
// A reader that sees any word of a write in progress synchronizes with that
// word's release store, so its s2 is at least that write's odd value and
// it retries. On x86-64 each of these accesses is a plain mov.

#include "styx/core/types.hpp"
#include "styx/rt/push_result.hpp"

#include <array>
#include <atomic>
#include <cstring>
#include <type_traits>
#include <utility>

namespace styx::rt {

template <typename T>
    requires std::is_trivially_copyable_v<T>
class alignas(cache_line) SeqLock {
public:
    static constexpr usize words = (sizeof(T) + 7) / 8;
    static_assert(std::atomic<u64>::is_always_lock_free);
    static_assert(std::atomic<u32>::is_always_lock_free);

    explicit SeqLock(T const& initial) noexcept { put(initial); }
    // Holds a value-initialized T (an array of seqlocks is built this way).
    SeqLock() noexcept
        : SeqLock(T{})
    {
    }

    // Writer thread only (one writer at a time).
    void store(T const& v) noexcept
    {
        u32 const s = seq_.load(std::memory_order_relaxed);
        seq_.store(s + 1, std::memory_order_relaxed);
        put(v);
        seq_.store(s + 2, std::memory_order_release);
    }

    // Any thread. Retries while a write is in progress.
    [[nodiscard]] T load() const noexcept
    {
        std::array<u64, words> buf{};
        for (;;) {
            u32 const s1 = seq_.load(std::memory_order_acquire);
            read_words(buf, std::make_index_sequence<words>{});
            u32 const s2 = seq_.load(std::memory_order_relaxed);
            if ((s1 & 1U) == 0 && s1 == s2) {
                break;
            }
        }
        T out{};
        std::memcpy(&out, buf.data(), sizeof(T));
        return out;
    }

private:
    void put(T const& v) noexcept
    {
        std::array<u64, words> buf{};
        std::memcpy(buf.data(), &v, sizeof(T));
        write_words(buf, std::make_index_sequence<words>{});
    }

    // Unrolled at compile time: constant indices, no bounds checks.
    template <usize... I>
    void read_words(std::array<u64, words>& buf,
                    std::index_sequence<I...> /*unused*/) const noexcept
    {
        ((std::get<I>(buf) = std::get<I>(w_).load(std::memory_order_acquire)), ...);
    }
    template <usize... I>
    void write_words(std::array<u64, words> const& buf,
                     std::index_sequence<I...> /*unused*/) noexcept
    {
        (std::get<I>(w_).store(std::get<I>(buf), std::memory_order_release), ...);
    }

    std::atomic<u32> seq_{0};                 // written by the writer only
    std::array<std::atomic<u64>, words> w_{}; // written by the writer only
};

} // namespace styx::rt
