// §4.1: the index table (local index → handshake or keypair).
#include "styx/session/index_table.hpp"

#include "styx/core/types.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/random.hpp"

#include "test_support.hpp"

#include <gtest/gtest.h>

#include <atomic>
#include <optional>
#include <set>
#include <thread>
#include <vector>

namespace styx::session {
namespace {

using Kind = IndexTable::Kind;

// The allocated index; fails the test if the table refused.
u32 must(std::optional<u32> i)
{
    if (!i) {
        ADD_FAILURE() << "allocate() failed";
        return 0;
    }
    return *i;
}

TEST(IndexTableTest, ReservedIndicesAreInvisibleUntilBound)
{
    test::IndexRandom rng;
    IndexTable t(8, rng);
    u32 const i = must(t.allocate());
    EXPECT_EQ(t.find(i).kind, Kind::none) << "a reserved index is not yet anything";

    t.bind_handshake(i, PeerId{7});
    auto e = t.find(i);
    EXPECT_EQ(e.kind, Kind::handshake);
    EXPECT_EQ(e.value, 7U);

    t.bind_keypair(i, 12);
    e = t.find(i);
    EXPECT_EQ(e.kind, Kind::keypair);
    EXPECT_EQ(e.value, 12U);

    t.release(i);
    EXPECT_EQ(t.find(i).kind, Kind::none);
}

TEST(IndexTableTest, IndicesAreTheRandomDrawsAndUnique)
{
    test::IndexRandom rng;
    rng.push(0xDEADBEEF);
    IndexTable t(1000, rng);
    EXPECT_EQ(t.allocate(), 0xDEADBEEFU);

    std::set<u32> seen{0xDEADBEEF};
    SystemRandom sys;
    IndexTable big(1000, sys);
    for (int i = 0; i < 1000; ++i) {
        u32 const idx = must(big.allocate());
        EXPECT_TRUE(seen.insert(idx).second || idx == 0xDEADBEEF) << "duplicate " << idx;
        big.bind_handshake(idx, PeerId{static_cast<u32>(i)});
    }
    for (u32 const idx : seen) {
        if (idx != 0xDEADBEEF) {
            EXPECT_EQ(big.find(idx).kind, Kind::handshake);
        }
    }
}

// A draw that lands on an occupied slot is drawn again, so an index is never
// shared, even by two values that differ only in their high bits.
TEST(IndexTableTest, ACollidingDrawIsDrawnAgain)
{
    test::IndexRandom rng;
    IndexTable t(4, rng);
    u32 const slots = static_cast<u32>(t.slot_count());
    rng.push(5);
    rng.push(5 + slots);       // same slot, different index: rejected
    rng.push(5);               // the same index: rejected
    rng.push(6 + (3 * slots)); // a free slot
    ASSERT_EQ(t.allocate(), 5U);
    t.bind_handshake(5, PeerId{1});
    EXPECT_EQ(t.allocate(), 6 + (3 * slots));
    EXPECT_EQ(rng.draws(), 4U);
    // The index that shares slot 5 is not found.
    EXPECT_EQ(t.find(5 + slots).kind, Kind::none);
    EXPECT_EQ(t.find(5).kind, Kind::handshake);
}

// Feature 2 §3.3: the caller's predicate picks which indices it may take
// (the engine's: the low byte names the peer's owner worker). A draw the
// predicate refuses is drawn again without touching the table, and a draw
// it accepts still redraws on a collision.
bool low_byte_mod_4_is_2(void const* /*ctx*/, u32 index) noexcept
{
    return (index & 0xffU) % 4 == 2;
}

TEST(IndexTableTest, APredicateIsHonouredAndCollisionsStillRedraw)
{
    test::IndexRandom rng;
    IndexTable t(4, rng);
    u32 const slots = static_cast<u32>(t.slot_count());
    IndexTable::Filter const filter{.accepts = low_byte_mod_4_is_2, .ctx = nullptr};
    rng.push(0x100); // low byte 0: refused
    rng.push(0x203); // low byte 3: refused
    rng.push(0x306); // low byte 6: 6 % 4 == 2, taken
    ASSERT_EQ(t.allocate(filter), 0x306U);
    t.bind_handshake(0x306, PeerId{1});
    rng.push(0x306 + slots); // accepted, but its slot is taken: redrawn
    rng.push(0x7);           // refused
    rng.push(0x40a);         // low byte 10: accepted, free
    EXPECT_EQ(t.allocate(filter), 0x40aU);
    EXPECT_EQ(rng.draws(), 6U);
    EXPECT_EQ(t.live(), 2U);

    // Many draws from the system source: every index honours the predicate.
    // The filter confines indices to the quarter of the slots whose low
    // bits match, so 250 of them fill those slots as far as an unfiltered
    // table of 1000 fills all of its slots.
    SystemRandom sys;
    IndexTable big(1000, sys);
    for (int i = 0; i < 250; ++i) {
        u32 const idx = must(big.allocate(filter));
        EXPECT_TRUE(low_byte_mod_4_is_2(nullptr, idx)) << idx;
    }
}

// Without a filter (the default) every index is acceptable, as before.
TEST(IndexTableTest, NoFilterAcceptsAnyIndex)
{
    test::IndexRandom rng;
    IndexTable t(4, rng);
    rng.push(0x100);
    EXPECT_EQ(t.allocate(IndexTable::Filter{}), 0x100U);
    EXPECT_EQ(rng.draws(), 1U);
}

TEST(IndexTableTest, FullTableFailsCleanly)
{
    SystemRandom rng;
    IndexTable t(3, rng);
    std::vector<u32> held;
    held.reserve(3);
    for (int i = 0; i < 3; ++i) {
        held.push_back(must(t.allocate()));
    }
    EXPECT_FALSE(t.allocate().has_value()) << "max_live reached";
    t.release(held.back());
    EXPECT_TRUE(t.allocate().has_value());
}

TEST(IndexTableTest, UnknownIndexIsNone)
{
    SystemRandom rng;
    IndexTable const t(16, rng);
    EXPECT_EQ(t.find(0).kind, Kind::none);
    EXPECT_EQ(t.find(0xFFFFFFFF).kind, Kind::none);
}

// Readers on other threads see either nothing or the value that was bound to
// that exact index, never a torn or stale pairing (run under TSan in CI).
TEST(IndexTableTest, ConcurrentReadersSeeConsistentEntries)
{
    SystemRandom rng;
    IndexTable t(64, rng);
    std::atomic<bool> stop{false};
    std::atomic<u32> last{0};
    std::atomic<u64> bad{0};
    auto reader = [&] {
        while (!stop.load(std::memory_order_relaxed)) {
            u32 const idx = last.load(std::memory_order_relaxed);
            auto const e = t.find(idx);
            // The writer binds every index to (index ^ 0x5A5A5A5A) & value_mask.
            if (e.kind != Kind::none && e.value != ((idx ^ 0x5A5A5A5AU) & IndexTable::value_mask)) {
                bad.fetch_add(1, std::memory_order_relaxed);
            }
        }
    };
    std::thread r1(reader);
    std::thread r2(reader);
    for (int round = 0; round < 20'000; ++round) {
        u32 const idx = must(t.allocate());
        u32 const v = (idx ^ 0x5A5A5A5AU) & IndexTable::value_mask;
        if ((round & 1) == 0) {
            t.bind_handshake(idx, PeerId{v});
        } else {
            t.bind_keypair(idx, v);
        }
        last.store(idx, std::memory_order_relaxed);
        t.release(idx);
    }
    stop.store(true);
    r1.join();
    r2.join();
    EXPECT_EQ(bad.load(), 0U);
}

} // namespace
} // namespace styx::session
