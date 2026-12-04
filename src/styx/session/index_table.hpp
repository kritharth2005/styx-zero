#pragma once

// The index table (feature 1 §4.1): local index → the handshake or keypair
// that owns it. Every data packet is found by its receiver index alone
// (invariant 2), so `find` is on the data path; everything else is on the
// handshake path.
//
// Direct-mapped: the low bits of an index select its slot, and each slot
// holds at most one index. `allocate` draws random 32-bit values until it
// finds one whose slot is free (§4.1: "drawing random values until one is
// free"), so indices stay uniformly random, two live indices can never be
// equal (equal indices share a slot), and a lookup is one 8-byte acquire
// load and a compare: no probing, no tombstones, no lock (decision 0015).
//
// The table has 4 × max_live slots rounded up to a power of two, so at
// most a quarter of them are used and a draw is rejected with probability
// ≤ 1/4: on average at most 4/3 draws per index.
//
// A later feature may replace the implementation (§4.1); the public members
// below are the interface.
//
// Threads: `find` from any thread, inside an RCU read-side critical section
// when the caller then dereferences a keypair (§4.3). `allocate` from any
// thread (a CAS claims the slot). `bind_*` and `release` only by the holder
// of that index.

#include "styx/core/types.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/random.hpp"

#include <atomic>
#include <memory>
#include <optional>
#include <vector>

namespace styx::session {

// Which indices a caller may take (feature 2 §3.3: the engine accepts only
// indices whose low byte names the peer's owner worker, so the kernel steers
// the peer's data to that worker). No function: any index.
struct IndexFilter {
    bool (*accepts)(void const* ctx, u32 index) noexcept = nullptr;
    void const* ctx = nullptr;
};

class IndexTable {
public:
    enum class Kind : u8 {
        none,      // not a live, bound index
        handshake, // `value` is the PeerId whose handshake owns the index
        keypair,   // `value` is the keypair's slab slot
    };
    struct Entry {
        Kind kind = Kind::none;
        u32 value = 0;
    };

    // Values are 30 bits (the slot word packs index, kind and value).
    static constexpr u32 value_mask = (u32{1} << 30U) - 1;

    // `max_live` is the most indices that may be allocated at once. `rng`
    // must be safe to call from every thread that allocates, and outlive
    // the table.
    IndexTable(usize max_live, RandomSource& rng);

    using Filter = IndexFilter;

    // A fresh random index that `filter` accepts, reserved: `find` reports
    // it as none until it is bound. Draws the filter refuses are drawn
    // again (expected 1/p draws for an acceptance probability p). Empty
    // when `max_live` indices are already allocated; the handshake then
    // fails cleanly (§4.3).
    [[nodiscard]] std::optional<u32> allocate(Filter filter = {}) noexcept;

    void bind_handshake(u32 index, PeerId peer) noexcept;
    void bind_keypair(u32 index, u32 slab_slot) noexcept;
    void release(u32 index) noexcept;

    [[nodiscard]] Entry find(u32 index) const noexcept
    {
        u64 const w = slots_[index & mask_].load(std::memory_order_acquire);
        auto const kind = static_cast<u32>(w >> kind_shift) & 3U;
        if (static_cast<u32>(w) != index || kind < tag_handshake) {
            return {};
        }
        return Entry{.kind = kind == tag_handshake ? Kind::handshake : Kind::keypair,
                     .value = static_cast<u32>(w >> value_shift)};
    }

    [[nodiscard]] usize slot_count() const noexcept { return mask_ + 1; }
    [[nodiscard]] usize live() const noexcept
    {
        return live_->count.load(std::memory_order_relaxed);
    }

private:
    // Slot word: bits 0..31 index, 32..33 tag, 34..63 value. A word of 0 is
    // an empty slot (tag 0), whatever index 0 would be.
    static constexpr u32 kind_shift = 32;
    static constexpr u32 value_shift = 34;
    static constexpr u32 tag_empty = 0;
    static constexpr u32 tag_reserved = 1;
    static constexpr u32 tag_handshake = 2;
    static constexpr u32 tag_keypair = 3;
    static_assert(std::atomic<u64>::is_always_lock_free);

    [[nodiscard]] static u64 word(u32 index, u32 tag, u32 value) noexcept
    {
        return u64{index} | (u64{tag} << kind_shift) | (u64{value} << value_shift);
    }
    void bind(u32 index, u32 tag, u32 value) noexcept;

    RandomSource* rng_; // not owned
    usize max_live_;
    usize mask_;
    std::vector<std::atomic<u64>> slots_; // sized once, in the constructor

    // Written by every allocating and releasing thread. On its own cache
    // line, away from mask_ and slots_, which `find` reads on every data
    // packet; held by pointer so tables embedded in other objects carry no
    // alignment padding.
    struct alignas(64) LiveCount {
        std::atomic<usize> count{0};
    };
    std::unique_ptr<LiveCount> live_;
};

} // namespace styx::session
