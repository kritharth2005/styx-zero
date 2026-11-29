#pragma once

// The replay window (feature 1 §6.2): RFC 6479, a ring of 128 u64 words
// (8192 bits) giving a window of 8128 counters. Advancing clears whole words;
// nothing shifts. The algorithm is wireguard-go's replay.Filter (the version
// tools/xcheck pins), whose cases tests/session/replay_test.cpp ports.
//
// Split as §6.1 requires:
// - may_accept (step 5) is read-only and may run on any thread, before
//   decryption, so a packet that would be rejected costs no AEAD.
// - check_and_set (step 7) is authoritative and runs only in the peer's
//   ordered receive stage, after the packet authenticated (invariant 3).
//
// Every word is a std::atomic so that the pre-check's reads racing with the
// ordered stage's writes are defined behaviour. All accesses are relaxed:
// on x86-64 and AArch64 a relaxed load or store of an aligned u64 is a plain
// mov / ldr / str, so the atomics cost nothing over plain words. The single
// writer never needs a read-modify-write instruction. A stale pre-check is
// harmless: it can let a duplicate reach decryption (step 7 then drops it)
// or drop a packet the window had just moved past, which is what step 7
// would also do.

#include "styx/core/types.hpp"
#include "styx/proto/constants.hpp"

#include <algorithm>
#include <array>
#include <atomic>

namespace styx::session {

class ReplayWindow {
public:
    // §6.1 step 5. Any thread.
    [[nodiscard]] bool may_accept(u64 counter) const noexcept
    {
        if (counter >= proto::reject_after_messages) {
            return false;
        }
        u64 const last = last_.load(std::memory_order_relaxed);
        if (counter > last) {
            return true; // the window would move forward
        }
        if (last - counter > proto::replay_window) {
            return false; // behind the window
        }
        // Masked with block_mask, so always < ring_blocks; .at() would add a
        // bounds check per packet.
        usize const block = (counter >> block_bits_log) & block_mask;
        // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index)
        u64 const word = ring_[block].load(std::memory_order_relaxed);
        return ((word >> (counter & bit_mask)) & 1U) == 0;
    }

    // §6.1 step 7. Only the peer's ordered receive stage.
    [[nodiscard]] bool check_and_set(u64 counter) noexcept
    {
        if (counter >= proto::reject_after_messages) {
            return false;
        }
        u64 const index_block = counter >> block_bits_log;
        u64 const last = last_.load(std::memory_order_relaxed);
        if (counter > last) {
            u64 const current = last >> block_bits_log;
            // Clear the whole ring at most once.
            u64 const diff = std::min(index_block - current, ring_blocks);
            for (u64 i = current + 1; i <= current + diff; ++i) {
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index): masked
                ring_[i & block_mask].store(0, std::memory_order_relaxed);
            }
            last_.store(counter, std::memory_order_relaxed);
        } else if (last - counter > proto::replay_window) {
            return false;
        }
        // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index): masked
        auto& slot = ring_[index_block & block_mask];
        u64 const old = slot.load(std::memory_order_relaxed);
        u64 const now = old | (u64{1} << (counter & bit_mask));
        slot.store(now, std::memory_order_relaxed);
        return old != now;
    }

private:
    static constexpr u64 block_bits_log = 6; // 64 bits per word
    static constexpr u64 ring_blocks = proto::replay_ring_words;
    static constexpr u64 block_mask = ring_blocks - 1;
    static constexpr u64 bit_mask = 63;
    static_assert((ring_blocks & block_mask) == 0, "ring size must be a power of two");
    static_assert(proto::replay_window == (ring_blocks - 1) * 64);

    std::atomic<u64> last_{0};
    std::array<std::atomic<u64>, ring_blocks> ring_{};
};

} // namespace styx::session
