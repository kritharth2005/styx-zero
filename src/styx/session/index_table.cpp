#include "styx/session/index_table.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/random.hpp"

#include <array>
#include <atomic>
#include <bit>
#include <memory>
#include <optional>

namespace styx::session {
namespace {

// With at most a quarter of the slots in use, 200 rejected draws in a row has
// probability below 4^-200: only a broken random source gets there.
constexpr int max_draws = 200;

} // namespace

IndexTable::IndexTable(usize max_live, RandomSource& rng)
    : rng_(&rng)
    , max_live_(max_live)
    , mask_(std::bit_ceil(max_live * 4) - 1)
    , slots_(mask_ + 1)
    , live_(std::make_unique<LiveCount>())
{
    STYX_ASSERT(max_live > 0);
    STYX_ASSERT(mask_ <= u32{0xFFFFFFFF}); // the slot comes from 32 index bits
}

std::optional<u32> IndexTable::allocate() noexcept
{
    // Count first, so concurrent allocators can never exceed max_live and
    // the table never runs above a quarter full.
    if (live_->count.fetch_add(1, std::memory_order_relaxed) >= max_live_) {
        live_->count.fetch_sub(1, std::memory_order_relaxed);
        return std::nullopt;
    }
    for (int i = 0; i < max_draws; ++i) {
        std::array<u8, 4> b{};
        rng_->fill(b);
        u32 const index = u32{b[0]} | (u32{b[1]} << 8U) | (u32{b[2]} << 16U) | (u32{b[3]} << 24U);
        u64 expected = 0;
        if (slots_[index & mask_].compare_exchange_strong(expected, word(index, tag_reserved, 0),
                                                          std::memory_order_relaxed)) {
            return index;
        }
    }
    bool const random_source_works = false; // it kept returning occupied slots
    STYX_ASSERT(random_source_works);
    return std::nullopt;
}

void IndexTable::bind(u32 index, u32 tag, u32 value) noexcept
{
    STYX_ASSERT(value <= value_mask);
    auto& slot = slots_[index & mask_];
    u64 const w = slot.load(std::memory_order_relaxed);
    // The caller holds `index`.
    STYX_ASSERT(static_cast<u32>(w) == index);
    STYX_ASSERT((static_cast<u32>(w >> kind_shift) & 3U) != tag_empty);
    // Release: whatever the value refers to is fully written before a
    // reader that acquires this word can see it.
    slot.store(word(index, tag, value), std::memory_order_release);
}

void IndexTable::bind_handshake(u32 index, PeerId peer) noexcept
{
    bind(index, tag_handshake, static_cast<u32>(peer));
}

void IndexTable::bind_keypair(u32 index, u32 slab_slot) noexcept
{
    bind(index, tag_keypair, slab_slot);
}

void IndexTable::release(u32 index) noexcept
{
    auto& slot = slots_[index & mask_];
    u64 const w = slot.load(std::memory_order_relaxed);
    STYX_ASSERT(static_cast<u32>(w) == index);
    STYX_ASSERT((static_cast<u32>(w >> kind_shift) & 3U) != tag_empty);
    slot.store(0, std::memory_order_release);
    live_->count.fetch_sub(1, std::memory_order_relaxed);
}

} // namespace styx::session
