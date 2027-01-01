// Feature 5 §5.1, §11.1: per-peer retirement in the InflightTable, alone and
// with jobs handed to helper threads through the deque.
#include "styx/engine/inflight_table.hpp"
#include "styx/engine/ws_deque.hpp"

#include "styx/core/types.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdlib>
#include <map>
#include <optional>
#include <random>
#include <thread>
#include <utility>
#include <vector>

namespace styx::engine {
namespace {

struct Job {
    u32 peer = 0;
    u32 seq = 0; // per peer, in open order
    std::array<u8, 48> bytes{};
};
using Table = InflightTable<Job>;

// The value, or abort: the test cannot go on without it.
template <typename T>
T must(std::optional<T> v)
{
    if (!v) {
        std::abort();
    }
    return std::move(*v);
}

TEST(InflightTableTest, RetiresInOrderPerPeerAndSkipsBlockedPeersOnly)
{
    Table t;
    auto const a0 = must(t.open(1, Job{.peer = 1, .seq = 0}));
    auto const b0 = must(t.open(2, Job{.peer = 2, .seq = 0}));
    auto const a1 = must(t.open(1, Job{.peer = 1, .seq = 1}));
    std::vector<std::pair<u32, u32>> out;
    auto record = [&](Table::SlotId, Job const& j) {
        out.emplace_back(j.peer, j.seq);
    };

    t.complete(a1);
    t.complete(b0);
    EXPECT_EQ(t.retire(record), 1U); // b0; a1 waits behind a0
    ASSERT_EQ(out.size(), 1U);
    EXPECT_EQ(out[0], std::make_pair(2U, 0U));
    t.complete(a0);
    EXPECT_EQ(t.retire(record), 2U);
    ASSERT_EQ(out.size(), 3U);
    EXPECT_EQ(out[1], std::make_pair(1U, 0U));
    EXPECT_EQ(out[2], std::make_pair(1U, 1U));
    EXPECT_EQ(t.open_count(), 0U);
}

// The owner sleeps only when nothing could retire: a done slot behind its
// peer's open one does not count (decision 0059).
TEST(InflightTableTest, AnyRetirableSkipsDoneSlotsBehindOpenOnes)
{
    Table t;
    auto const a0 = must(t.open(1, Job{.peer = 1, .seq = 0}));
    auto const a1 = must(t.open(1, Job{.peer = 1, .seq = 1}));
    auto const b0 = must(t.open(2, Job{.peer = 2, .seq = 0}));
    EXPECT_FALSE(t.any_retirable());
    t.complete(a1);
    EXPECT_FALSE(t.any_retirable()); // a1 waits behind a0
    t.complete(b0);
    EXPECT_TRUE(t.any_retirable());
    EXPECT_EQ(t.retire([](Table::SlotId, Job const&) {}), 1U);
    EXPECT_FALSE(t.any_retirable());
    t.complete(a0);
    EXPECT_TRUE(t.any_retirable());
    EXPECT_EQ(t.retire([](Table::SlotId, Job const&) {}), 2U);
    EXPECT_FALSE(t.any_retirable());
}

struct CountedJob {
    u32 count = 0;
};

// 0060: the per-peer share counts packets, the filling job's included.
TEST(InflightTableTest, OpenPacketsForSumsOnlyThatPeersOpenJobs)
{
    InflightTable<CountedJob> t;
    auto const a = must(t.open(1, CountedJob{.count = 5}));
    auto const b = must(t.open(2, CountedJob{.count = 7}));
    auto const c = must(t.open(1, CountedJob{.count = 1}));
    EXPECT_EQ(t.open_packets_for(1), 6U);
    EXPECT_EQ(t.open_packets_for(2), 7U);
    t.job(c).count = 4; // still filling
    EXPECT_EQ(t.open_packets_for(1), 9U);
    t.complete(a);
    t.complete(b);
    EXPECT_EQ(t.retire([](u32, CountedJob const&) {}), 2U);
    EXPECT_EQ(t.open_packets_for(1), 4U);
    EXPECT_EQ(t.open_packets_for(2), 0U);
}

TEST(InflightTableTest, FullTableRefusesThenReusesRetiredSlots)
{
    Table t;
    std::vector<Table::SlotId> slots;
    slots.reserve(Table::capacity);
    for (u32 i = 0; i < Table::capacity; ++i) {
        slots.push_back(must(t.open(i, Job{.peer = i})));
    }
    EXPECT_TRUE(t.full());
    EXPECT_FALSE(t.open(0, Job{}).has_value());
    t.complete(slots[5]);
    EXPECT_EQ(t.retire([](Table::SlotId, Job const&) {}), 1U);
    EXPECT_EQ(t.open(7, Job{.peer = 7}), std::optional<Table::SlotId>(slots[5]));
}

// Random interleavings of done flags across peers: each peer's slots retire
// in its open order, never before they are done, and all of them retire.
TEST(InflightTableTest, RandomInterleavingsKeepPerPeerOrder)
{
    std::mt19937 rng(51); // NOLINT(cert-msc32-c,cert-msc51-cpp): fixed seed, reproducible
    for (int round = 0; round < 2000; ++round) {
        Table t;
        u32 const peers = static_cast<u32>(1 + (rng() % 4));
        std::map<u32, u32> next_open;
        std::map<u32, u32> next_retire;
        std::vector<Table::SlotId> open;
        std::vector<bool> done(Table::capacity, false);
        bool ok = true;
        auto check = [&](Table::SlotId s, Job const& j) {
            ok = ok && done[s] && j.seq == next_retire[j.peer]++;
            done[s] = false;
        };
        for (int step = 0; step < 200; ++step) {
            if (!t.full() && (open.empty() || rng() % 2 == 0)) {
                u32 const p = static_cast<u32>(rng() % peers);
                auto const s = must(t.open(p, Job{.peer = p, .seq = next_open[p]++}));
                open.push_back(s);
            } else if (!open.empty()) {
                usize const i = rng() % open.size();
                done[open[i]] = true;
                t.complete(open[i]);
                open.erase(open.begin() + static_cast<std::ptrdiff_t>(i));
            }
            if (rng() % 3 == 0) {
                (void)t.retire(check);
            }
        }
        for (auto const s : open) {
            done[s] = true;
            t.complete(s);
        }
        (void)t.retire(check);
        ASSERT_TRUE(ok) << "round " << round;
        ASSERT_EQ(t.open_count(), 0U) << "round " << round;
        for (auto const& [p, n] : next_open) {
            ASSERT_EQ(next_retire[p], n) << "round " << round << " peer " << p;
        }
    }
}

// The owner opens jobs and offers them on its deque; helpers steal, write
// the job's bytes in place and complete it; the owner retires. Per-peer
// order holds and every byte a helper wrote is seen (run under TSan in CI).
// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST(InflightTableTest, HelpersCompleteOwnerRetiresInOrder)
{
    constexpr u32 jobs = 100'000;
    constexpr u32 peers = 3;
    Table t;
    auto d = must(WsDeque<Table::SlotId>::create(Table::capacity));
    std::atomic<bool> stop{false};
    auto run = [&](Table::SlotId s) {
        Job& j = t.job(s);
        std::ranges::fill(j.bytes, static_cast<u8>(j.seq));
        t.complete(s);
    };
    std::vector<std::thread> helpers;
    helpers.reserve(2);
    for (int h = 0; h < 2; ++h) {
        helpers.emplace_back([&] {
            Table::SlotId s = 0;
            while (!stop.load(std::memory_order_acquire)) {
                if (d.steal(s) == WsDeque<Table::SlotId>::Steal::taken) {
                    run(s);
                }
            }
        });
    }
    std::array<u32, peers> next_open{};
    std::array<u32, peers> next_retire{};
    u64 bad = 0;
    auto retire = [&](Table::SlotId, Job const& j) {
        bad += j.seq == next_retire.at(j.peer)++ ? 0 : 1;
        bad +=
            std::ranges::all_of(j.bytes, [&](u8 b) { return b == static_cast<u8>(j.seq); }) ? 0 : 1;
    };
    std::mt19937 rng(7); // NOLINT(cert-msc32-c,cert-msc51-cpp): fixed seed, reproducible
    u32 opened = 0;
    while (opened < jobs) {
        if (!t.full()) {
            u32 const p = static_cast<u32>(rng() % peers);
            auto const s = must(t.open(p, Job{.peer = p, .seq = next_open.at(p)++}));
            ++opened;
            if (!d.push(s)) {
                run(s); // deque full: inline (§3)
            }
        }
        // Sometimes run the newest job inline, else offer it again.
        if (auto s = d.take(); s && (rng() % 4 == 0 || !d.push(*s))) {
            run(*s);
        }
        (void)t.retire(retire);
    }
    while (t.open_count() > 0) {
        if (auto s = d.take()) {
            run(*s);
        }
        (void)t.retire(retire);
    }
    stop.store(true, std::memory_order_release);
    for (auto& h : helpers) {
        h.join();
    }
    EXPECT_EQ(bad, 0U);
    for (u32 p = 0; p < peers; ++p) {
        EXPECT_EQ(next_retire.at(p), next_open.at(p));
    }
}

} // namespace
} // namespace styx::engine
