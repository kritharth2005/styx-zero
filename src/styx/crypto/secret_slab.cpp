#include "styx/crypto/secret_slab.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/locked_memory.hpp"
#include "styx/crypto/secret.hpp"

#include <atomic>
#include <bit>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

namespace styx::crypto {
namespace {

constexpr u64 link_mask = 0xFFFFFFFF;

u64 head_word(u64 tag, u32 link) noexcept
{
    return (tag << 32U) | link;
}

} // namespace

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): one caller, ObjectSlab::create
std::expected<SecretSlab, LockedMemoryError> SecretSlab::create(usize object_size,
                                                                usize slots) noexcept
{
    STYX_ASSERT(object_size > 0);
    STYX_ASSERT(slots > 0);
    STYX_ASSERT(slots < link_mask); // links are slot + 1 in 32 bits
    usize const slot_size = (object_size + line - 1) / line * line;
    auto region = LockedRegion::create(region_bytes(object_size, slots));
    if (!region) {
        return std::unexpected(region.error());
    }
    auto state = std::make_unique<State>();
    state->next = std::vector<std::atomic<u32>>(slots);
    // All slots free, in order: slot i links to i + 1.
    for (usize i = 0; i + 1 < slots; ++i) {
        state->next[i].store(static_cast<u32>(i + 2), std::memory_order_relaxed);
    }
    state->head.store(head_word(0, 1), std::memory_order_relaxed);
    return SecretSlab(std::move(*region), slot_size, slots, std::move(state));
}

std::optional<u32> SecretSlab::acquire() noexcept
{
    auto& s = *state_;
    u64 head = s.head.load(std::memory_order_acquire);
    for (;;) {
        auto const link = static_cast<u32>(head & link_mask);
        if (link == 0) {
            return std::nullopt;
        }
        u32 const next = s.next[link - 1].load(std::memory_order_relaxed);
        // The tag changes on every successful CAS, so a head that was popped
        // and pushed back in between (ABA) does not match.
        if (s.head.compare_exchange_weak(head, head_word((head >> 32U) + 1, next),
                                         std::memory_order_acquire, std::memory_order_acquire)) {
            s.in_use.fetch_add(1, std::memory_order_relaxed);
            return link - 1;
        }
    }
}

void SecretSlab::release(u32 slot) noexcept
{
    auto& s = *state_;
    STYX_ASSERT(slot < slots_);
    zeroize(slot_bytes(slot));
    u64 head = s.head.load(std::memory_order_relaxed);
    for (;;) {
        s.next[slot].store(static_cast<u32>(head & link_mask), std::memory_order_relaxed);
        // Release: the zeroization and link happen before the next acquirer's use.
        if (s.head.compare_exchange_weak(head, head_word((head >> 32U) + 1, slot + 1),
                                         std::memory_order_release, std::memory_order_relaxed)) {
            s.in_use.fetch_sub(1, std::memory_order_relaxed);
            return;
        }
    }
}

u32 SecretSlab::slot_of(void const* p) const noexcept
{
    auto const base = std::bit_cast<std::uintptr_t>(region_.bytes().data());
    auto const addr = std::bit_cast<std::uintptr_t>(p);
    STYX_ASSERT(addr >= base);
    STYX_ASSERT(addr < base + (slots_ * slot_size_));
    usize const off = addr - base;
    STYX_ASSERT(off % slot_size_ == 0);
    return static_cast<u32>(off / slot_size_);
}

} // namespace styx::crypto
