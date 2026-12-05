#include "styx/rt/buffer_pool.hpp"

#include "ring_stress.hpp"
#include "styx/core/types.hpp"
#include "styx/rt/spsc_ring.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <span>
#include <thread>
#include <utility>
#include <vector>

namespace styx::rt {
namespace {

using test::must;

BufferPool make_pool(u32 worker, u32 small, u32 large)
{
    auto p = BufferPool::create(worker, PoolConfig{.small_count = small, .large_count = large});
    if (!p) {
        std::abort();
    }
    return std::move(*p);
}

BufId take(BufferPool& pool, SizeClass c)
{
    return must(pool.alloc(c));
}

class BufferPoolTest : public ::testing::Test {
protected:
    void SetUp() override { GTEST_FLAG_SET(death_test_style, "threadsafe"); }
};

TEST_F(BufferPoolTest, StridesAndHeadroomMatchTheDocument)
{
    // §5.1: Large is 256 B headroom + 64 KiB payload + tailroom in 68 KiB;
    // Small is 2 KiB. Headroom covers the 16-byte data header and the
    // 12-byte virtio-net header.
    EXPECT_EQ(stride(SizeClass::large), usize{68} * 1024);
    EXPECT_EQ(stride(SizeClass::small), usize{2} * 1024);
    EXPECT_EQ(headroom, 256U);
    EXPECT_GE(stride(SizeClass::large) - headroom, usize{64} * 1024);
    EXPECT_GE(headroom, 16U + 12U);
}

TEST_F(BufferPoolTest, DefaultCountsMatchTheDocument)
{
    PoolConfig const d;
    EXPECT_EQ(d.large_count, 64U);
    EXPECT_EQ(d.small_count, 1024U);
}

TEST_F(BufferPoolTest, IdNamesClassWorkerAndSlot)
{
    BufferPool pool = make_pool(5, 4, 2);
    BufId const s = take(pool, SizeClass::small);
    BufId const l = take(pool, SizeClass::large);
    EXPECT_EQ(s.size_class(), SizeClass::small);
    EXPECT_EQ(l.size_class(), SizeClass::large);
    EXPECT_EQ(s.worker(), 5U);
    EXPECT_EQ(l.worker(), 5U);
    EXPECT_LT(s.slot(), 4U);
    EXPECT_LT(l.slot(), 2U);
    pool.free(s);
    pool.free(l);
}

TEST_F(BufferPoolTest, BuffersAreDistinctAndDoNotOverlap)
{
    BufferPool pool = make_pool(0, 16, 4);
    std::vector<BufId> ids;
    std::vector<std::pair<std::uintptr_t, std::uintptr_t>> ranges;
    for (SizeClass const c : {SizeClass::small, SizeClass::large}) {
        while (auto id = pool.alloc(c)) {
            std::span<u8> const b = pool.bytes(*id);
            EXPECT_EQ(b.size(), stride(c));
            // NOLINTNEXTLINE(*-reinterpret-cast): comparing addresses, never dereferenced
            auto const lo = reinterpret_cast<std::uintptr_t>(b.data());
            ranges.emplace_back(lo, lo + b.size());
            std::memset(b.data(), 0x5A, b.size()); // every byte is writable
            ids.push_back(*id);
        }
    }
    EXPECT_EQ(ids.size(), 20U);
    std::ranges::sort(ranges);
    for (usize i = 1; i < ranges.size(); ++i) {
        EXPECT_LE(ranges[i - 1].second, ranges[i].first);
    }
    for (BufId const id : ids) {
        pool.free(id);
    }
}

// alloc_bytes is alloc plus bytes in one lookup (decision 0027): the same
// buffers, in the same LIFO order, exhausted and counted the same way.
TEST_F(BufferPoolTest, AllocBytesNamesTheSameBufferAsAllocThenBytes)
{
    BufferPool pool = make_pool(0, 2, 1);
    for (SizeClass const c : {SizeClass::small, SizeClass::large}) {
        BufId const plain = take(pool, c);
        std::span<u8> const plain_bytes = pool.bytes(plain);
        pool.free(plain);
        auto const a = pool.alloc_bytes(c);
        ASSERT_TRUE(a.has_value());
        EXPECT_EQ(a->id.slot(), plain.slot()); // LIFO: the buffer just freed
        EXPECT_EQ(a->id.size_class(), c);
        EXPECT_EQ(a->bytes.data(), plain_bytes.data());
        EXPECT_EQ(a->bytes.size(), stride(c));
        EXPECT_EQ(pool.bytes(a->id).data(), a->bytes.data());
        pool.free(a->id);
    }
    BufId const l = take(pool, SizeClass::large);
    EXPECT_FALSE(pool.alloc_bytes(SizeClass::large).has_value());
    EXPECT_EQ(pool.exhausted(SizeClass::large), 1U);
    pool.free(l);
}

TEST_F(BufferPoolTest, MetadataTravelsWithTheBuffer)
{
    BufferPool pool = make_pool(0, 4, 1);
    BufId const id = take(pool, SizeClass::small);
    BufMeta& m = pool.meta(id);
    m = BufMeta{.offset = headroom, .length = 1420, .peer = 7, .segment_size = 0, .flags = 3};
    EXPECT_EQ(pool.meta(id).length, 1420U);
    EXPECT_EQ(pool.meta(id).peer, 7U);
    pool.free(id);
}

TEST_F(BufferPoolTest, ExhaustionReturnsNothingAndIsCounted)
{
    BufferPool pool = make_pool(0, 3, 1);
    std::vector<BufId> held;
    held.reserve(3);
    for (int i = 0; i < 3; ++i) {
        held.push_back(take(pool, SizeClass::small));
    }
    EXPECT_EQ(pool.available(SizeClass::small), 0U);
    EXPECT_FALSE(pool.alloc(SizeClass::small).has_value());
    EXPECT_FALSE(pool.alloc(SizeClass::small).has_value());
    EXPECT_EQ(pool.exhausted(SizeClass::small), 2U);
    EXPECT_EQ(pool.exhausted(SizeClass::large), 0U);
    // The other class is unaffected.
    BufId const l = take(pool, SizeClass::large);
    pool.free(l);
    pool.free(held.back());
    held.pop_back();
    EXPECT_TRUE(pool.alloc(SizeClass::small).has_value());
}

TEST_F(BufferPoolTest, LocalFreeIsLifoSoTheHotBufferIsReused)
{
    BufferPool pool = make_pool(0, 8, 1);
    BufId const a = take(pool, SizeClass::small);
    u32 const slot = a.slot();
    pool.free(a);
    EXPECT_EQ(take(pool, SizeClass::small).slot(), slot);
}

TEST_F(BufferPoolTest, RemoteFreeReturnsBuffersAndReportsTheWakeup)
{
    BufferPool pool = make_pool(0, 2, 1);
    BufId const a = take(pool, SizeClass::small);
    BufId const b = take(pool, SizeClass::small);
    EXPECT_FALSE(pool.alloc(SizeClass::small).has_value());
    bool wake_a = false;
    bool wake_b = true;
    std::thread other([&] {
        wake_a = pool.free_remote(a);
        wake_b = pool.free_remote(b);
    });
    other.join();
    EXPECT_TRUE(wake_a);  // the return ring was empty: ring the owner's doorbell
    EXPECT_FALSE(wake_b); // already non-empty
    // The owner drains the return ring when its own stack is empty.
    BufId const a2 = take(pool, SizeClass::small);
    BufId const b2 = take(pool, SizeClass::small);
    EXPECT_FALSE(pool.alloc(SizeClass::small).has_value());

    // Paused on an empty pool, the owner announces it will sleep; the next
    // remote free (of either class) must report the wakeup.
    EXPECT_TRUE(pool.nothing_returned_before_sleep());
    bool wake_a2 = false;
    std::thread again([&] { wake_a2 = pool.free_remote(a2); });
    again.join();
    EXPECT_TRUE(wake_a2);
    EXPECT_FALSE(pool.nothing_returned_before_sleep()); // a2 is waiting in the ring
    pool.free(b2);
}

// Owner and another thread pass 10^6 buffers back and forth: the owner
// allocates and hands each to the other thread through an SPSC ring; the
// other thread writes it and frees it remotely. Under TSan this checks the
// ownership hand-offs; everywhere it checks nothing is lost.
TEST_F(BufferPoolTest, RemoteFreeStress)
{
    constexpr u32 rounds = 1'000'000;
    BufferPool pool = make_pool(1, 64, 1);
    auto ring = must(SpscRing<BufId>::create(16));
    std::atomic<bool> done{false};
    std::thread other([&] {
        BufId id;
        for (;;) {
            if (ring.try_pop(id)) {
                std::span<u8> const b = pool.bytes(id);
                b[headroom] = static_cast<u8>(id.slot());
                (void)pool.free_remote(id);
            } else if (done.load(std::memory_order_acquire)) {
                if (!ring.try_pop(id)) {
                    return;
                }
                (void)pool.free_remote(id);
            } else {
                std::this_thread::yield();
            }
        }
    });
    u32 sent = 0;
    while (sent < rounds) {
        std::optional<BufId> id = pool.alloc(SizeClass::small);
        if (!id) {
            std::this_thread::yield();
            continue;
        }
        pool.bytes(*id)[headroom] = 0;
        if (!ring.try_push(*id)) {
            pool.free(*id);
            std::this_thread::yield();
            continue;
        }
        ++sent;
    }
    done.store(true, std::memory_order_release);
    other.join();
    pool.reclaim();
    EXPECT_EQ(pool.available(SizeClass::small), 64U);
}

TEST_F(BufferPoolTest, ForeignWorkerIdAborts)
{
    BufferPool a = make_pool(1, 2, 1);
    BufferPool b = make_pool(2, 2, 1);
    BufId const id = take(a, SizeClass::small);
    EXPECT_DEATH(b.free(id), "STYX_ASSERT failed: id.worker\\(\\) == worker_");
    a.free(id);
}

#if STYX_POOL_CHECKS

TEST_F(BufferPoolTest, DoubleFreeAborts)
{
    BufferPool pool = make_pool(0, 2, 1);
    BufId const id = take(pool, SizeClass::small);
    pool.free(id);
    EXPECT_DEATH(pool.free(id),
                 "STYX_ASSERT failed: k.generation\\[id.slot\\(\\)\\] == id.generation_");
}

TEST_F(BufferPoolTest, AccessAfterFreeAborts)
{
    BufferPool pool = make_pool(0, 2, 1);
    BufId const id = take(pool, SizeClass::small);
    pool.free(id);
    EXPECT_DEATH((void)pool.bytes(id),
                 "STYX_ASSERT failed: k.generation\\[id.slot\\(\\)\\] == id.generation_");
    EXPECT_DEATH((void)pool.meta(id),
                 "STYX_ASSERT failed: k.generation\\[id.slot\\(\\)\\] == id.generation_");
}

TEST_F(BufferPoolTest, StaleIdAfterReuseAborts)
{
    BufferPool pool = make_pool(0, 1, 1);
    BufId const old = take(pool, SizeClass::small);
    pool.free(old);
    BufId const fresh = take(pool, SizeClass::small);
    EXPECT_EQ(fresh.slot(), old.slot());
    EXPECT_DEATH((void)pool.bytes(old),
                 "STYX_ASSERT failed: k.generation\\[id.slot\\(\\)\\] == id.generation_");
    pool.free(fresh);
}

TEST_F(BufferPoolTest, DoubleRemoteFreeAborts)
{
    BufferPool pool = make_pool(0, 1, 1);
    BufId const id = take(pool, SizeClass::small);
    EXPECT_DEATH(
        {
            std::thread other([&] {
                (void)pool.free_remote(id);
                (void)pool.free_remote(id);
            });
            other.join();
            pool.reclaim();
        },
        "STYX_ASSERT failed: k.generation\\[id.slot\\(\\)\\] == id.generation_");
}

TEST_F(BufferPoolTest, UseFromAnotherThreadThanTheOwnerAborts)
{
    BufferPool pool = make_pool(0, 2, 1);
    EXPECT_DEATH(
        {
            std::thread other([&] { (void)pool.alloc(SizeClass::small); });
            other.join();
        },
        "STYX_ASSERT failed: std::this_thread::get_id\\(\\) == owner_");
}

#endif // STYX_POOL_CHECKS

#if STYX_POOL_POISONING

// ASan builds poison a buffer while it is free: a write through a pointer
// kept from before the free is reported, even though the generation check
// cannot see a raw pointer.
TEST_F(BufferPoolTest, WriteToAFreedBufferIsReportedByAsan)
{
    BufferPool pool = make_pool(0, 2, 1);
    BufId const id = take(pool, SizeClass::small);
    std::span<u8> const kept = pool.bytes(id);
    pool.free(id);
    EXPECT_DEATH(
        {
            u8 volatile* p = kept.data() + headroom;
            *p = 1;
        },
        "use-after-poison");
}

TEST_F(BufferPoolTest, RemotelyFreedBufferIsPoisonedAtOnce)
{
    BufferPool pool = make_pool(0, 2, 1);
    BufId const id = take(pool, SizeClass::small);
    std::span<u8> const kept = pool.bytes(id);
    std::thread other([&] { (void)pool.free_remote(id); });
    other.join();
    EXPECT_DEATH(
        {
            u8 volatile* p = kept.data();
            *p = 1;
        },
        "use-after-poison");
}

TEST_F(BufferPoolTest, AllocatedBufferIsUnpoisoned)
{
    BufferPool pool = make_pool(0, 1, 1);
    BufId const a = take(pool, SizeClass::small);
    pool.free(a);
    BufId const b = take(pool, SizeClass::small);
    std::span<u8> const bytes = pool.bytes(b);
    std::memset(bytes.data(), 0, bytes.size()); // no report
    pool.free(b);
}

#endif // STYX_POOL_POISONING

} // namespace
} // namespace styx::rt
