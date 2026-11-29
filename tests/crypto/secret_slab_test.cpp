// §4.3: the fixed-size slab for keypairs and other secrets.
#include "styx/crypto/secret_slab.hpp"

#include "styx/core/types.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <optional>
#include <set>
#include <thread>
#include <vector>

namespace styx::crypto {
namespace {

// The numeric address of `p` (not std::bit_cast; see locked_memory_test.cpp).
std::uintptr_t address_of(void const* p)
{
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    return reinterpret_cast<std::uintptr_t>(p);
}

// The acquired slot; fails the test if the slab refused.
u32 must(std::optional<u32> s)
{
    if (!s) {
        ADD_FAILURE() << "acquire() failed";
        return 0;
    }
    return *s;
}

TEST(SecretSlabTest, HandsOutEverySlotOnceThenFailsCleanly)
{
    auto slab = SecretSlab::create(100, 8);
    ASSERT_TRUE(slab.has_value());
    EXPECT_EQ(slab->slot_size(), 128U) << "rounded up to whole cache lines";
    std::set<u32> got;
    for (int i = 0; i < 8; ++i) {
        u32 const s = must(slab->acquire());
        EXPECT_TRUE(got.insert(s).second);
        EXPECT_EQ(address_of(slab->slot_bytes(s).data()) % 64, 0U);
    }
    EXPECT_FALSE(slab->acquire().has_value()) << "full: no allocation on demand";
    EXPECT_EQ(slab->in_use(), 8U);
    slab->release(*got.begin());
    EXPECT_EQ(slab->acquire(), *got.begin());
}

TEST(SecretSlabTest, ReleasedSlotsAreZeroed)
{
    auto slab = SecretSlab::create(64, 2);
    ASSERT_TRUE(slab.has_value());
    auto const s = must(slab->acquire());
    auto bytes = slab->slot_bytes(s);
    std::ranges::fill(bytes, u8{0xAB});
    slab->release(s);
    EXPECT_TRUE(std::ranges::all_of(slab->slot_bytes(s), [](u8 b) { return b == 0; }));
}

TEST(SecretSlabTest, SlotOfInvertsSlotBytes)
{
    auto slab = SecretSlab::create(200, 4);
    ASSERT_TRUE(slab.has_value());
    for (u32 i = 0; i < 4; ++i) {
        EXPECT_EQ(slab->slot_of(slab->slot_bytes(i).data()), i);
    }
}

// alignas(64) on purpose: the slab must place it on a cache-line boundary.
struct Thing { // NOLINT(clang-analyzer-optin.performance.Padding)
    u64 a = 0;
    alignas(64) u64 b = 0;
    explicit Thing(u64 v)
        : a(v)
        , b(v + 1)
    {
    }
};

TEST(SecretSlabTest, TypedSlabConstructsAndDestroys)
{
    auto slab = ObjectSlab<Thing>::create(3);
    ASSERT_TRUE(slab.has_value());
    Thing* t = slab->make(u64{41});
    ASSERT_NE(t, nullptr);
    EXPECT_EQ(t->a, 41U);
    EXPECT_EQ(t->b, 42U);
    u32 const slot = slab->slot_of(t);
    EXPECT_EQ(slab->at(slot), t);
    slab->destroy(t);
    EXPECT_EQ(slab->in_use(), 0U);
}

// Threads acquiring and releasing at once never get the same slot (TSan).
TEST(SecretSlabTest, ConcurrentAcquireReleaseNeverSharesASlot)
{
    auto slab = SecretSlab::create(64, 16);
    ASSERT_TRUE(slab.has_value());
    std::vector<std::atomic<int>> owners(16);
    std::atomic<int> shared{0};
    auto worker = [&] {
        for (int i = 0; i < 20'000; ++i) {
            auto const s = slab->acquire();
            if (!s) {
                continue;
            }
            if (owners[*s].fetch_add(1) != 0) {
                shared.fetch_add(1);
            }
            slab->slot_bytes(*s)[0] = 1; // a write the next owner must not race with
            owners[*s].fetch_sub(1);
            slab->release(*s);
        }
    };
    std::vector<std::thread> ts;
    ts.reserve(4);
    for (int i = 0; i < 4; ++i) {
        ts.emplace_back(worker);
    }
    for (auto& t : ts) {
        t.join();
    }
    EXPECT_EQ(shared.load(), 0);
    EXPECT_EQ(slab->in_use(), 0U);
}

} // namespace
} // namespace styx::crypto
