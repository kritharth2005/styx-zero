// §4.1: the index table (local index → handshake or keypair).
#include "styx/session/index_table.hpp"

#include "styx/core/types.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/random.hpp"

#include "test_support.hpp"

#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <map>
#include <optional>
#include <random>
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

// Feature 5 §11.1: random allocate, bind, release and lookups against a
// reference map, with the engine's owner filter.
TEST(IndexTableTest, RandomOperationsMatchAReferenceMap)
{
    SystemRandom rng;
    std::mt19937 pick(41); // NOLINT(cert-msc32-c,cert-msc51-cpp): fixed seed, reproducible
    constexpr usize max_live = 256;
    IndexTable t(max_live, rng);
    std::map<u32, IndexTable::Entry> ref;
    std::vector<u32> live;
    // The filter keeps a quarter of the slots, so a quarter of max_live keeps those a quarter full.
    constexpr usize filtered_live = max_live / 4;
    auto const owner_is_1 = [](void const*, u32 index) noexcept {
        return (index & 0xFFU) % 4 == 1;
    };
    for (int op = 0; op < 50'000; ++op) {
        u32 const r = static_cast<u32>(pick() % 10);
        if (r < 4 && live.size() < filtered_live) {
            u32 const idx =
                must(t.allocate(IndexTable::Filter{.accepts = owner_is_1, .ctx = nullptr}));
            ASSERT_EQ((idx & 0xFFU) % 4, 1U);
            ASSERT_FALSE(ref.contains(idx));
            ref[idx] = {};
            live.push_back(idx);
        } else if (r < 7 && !live.empty()) {
            u32 const idx = live[pick() % live.size()];
            u32 const v = static_cast<u32>(pick() & IndexTable::value_mask);
            if (pick() % 2 == 0) {
                t.bind_handshake(idx, PeerId{v});
                ref[idx] = {.kind = Kind::handshake, .value = v};
            } else {
                t.bind_keypair(idx, v);
                ref[idx] = {.kind = Kind::keypair, .value = v};
            }
        } else if (!live.empty()) {
            usize const i = pick() % live.size();
            t.release(live[i]);
            ref.erase(live[i]);
            live[i] = live.back();
            live.pop_back();
        }
        u32 const probe = pick() % 2 == 0 && !live.empty() ? live[pick() % live.size()]
                                                           : static_cast<u32>(pick());
        auto const got = t.find(probe);
        auto const it = ref.find(probe);
        auto const want = it == ref.end() ? IndexTable::Entry{} : it->second;
        ASSERT_EQ(got.kind, want.kind) << "op " << op;
        ASSERT_EQ(got.value, want.kind == Kind::none ? 0U : want.value) << "op " << op;
        ASSERT_EQ(t.live(), live.size());
    }
}

// Several writers allocate, bind and release at once (as the handshake and
// control threads and an owner's promotion do) while readers look up: a
// reader sees nothing or the exact value bound to that index (TSan).
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST(IndexTableTest, ConcurrentWritersAndReaders)
{
    SystemRandom rng;
    IndexTable t(512, rng);
    constexpr int writers = 3;
    std::atomic<bool> stop{false};
    std::atomic<u64> bad{0};
    std::array<std::atomic<u32>, writers> recent{};
    auto value_of = [](u32 idx) {
        return (idx * 2654435761U) & IndexTable::value_mask;
    };
    std::vector<std::thread> ts;
    ts.reserve(2);
    for (int r = 0; r < 2; ++r) {
        ts.emplace_back([&] {
            while (!stop.load(std::memory_order_relaxed)) {
                for (auto const& slot : recent) {
                    u32 const idx = slot.load(std::memory_order_relaxed);
                    auto const e = t.find(idx);
                    if (e.kind != Kind::none && e.value != value_of(idx)) {
                        bad.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            }
        });
    }
    std::vector<std::thread> ws;
    ws.reserve(writers);
    for (int w = 0; w < writers; ++w) {
        ws.emplace_back([&, w] {
            std::vector<u32> mine;
            for (int i = 0; i < 20'000; ++i) {
                if (mine.size() < 100) {
                    u32 const idx = must(t.allocate());
                    t.bind_keypair(idx, value_of(idx));
                    recent.at(static_cast<usize>(w)).store(idx, std::memory_order_relaxed);
                    mine.push_back(idx);
                } else {
                    t.release(mine.front());
                    mine.erase(mine.begin());
                }
            }
            for (u32 const idx : mine) {
                t.release(idx);
            }
        });
    }
    for (auto& w : ws) {
        w.join();
    }
    stop.store(true);
    for (auto& r : ts) {
        r.join();
    }
    EXPECT_EQ(bad.load(), 0U);
    EXPECT_EQ(t.live(), 0U);
}

} // namespace
} // namespace styx::session
