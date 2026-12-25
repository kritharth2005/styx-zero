// Engine shared state (feature 2 §3.3, §7, decision 0024): the owner and
// steering rule, the index table sized for the owner filter, the send
// path's allowed-IPs lookup, and the tick helpers.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/engine/shared.hpp"
#include "styx/proto/messages.hpp"
#include "styx/rt/timer_wheel.hpp"
#include "styx/session/allowed_ips.hpp"
#include "styx/session/index_table.hpp"
#include "styx/session/sessions.hpp"

#include "deterministic_random.hpp"

#include <gtest/gtest.h>

#include <array>
#include <optional>
#include <string_view>

namespace styx::engine {
namespace {

TEST(PeerTableTest, OwnerAndSteeringAgreeWithTheBpfProgram)
{
    // §3.2 sends receiver index i to member (i & 0xff) % W; §3.3 gives
    // peer p the owner p % W. An index steers to p's owner exactly when
    // the program would deliver it there.
    for (u32 const w : {1U, 2U, 3U, 4U, 7U, 64U}) {
        for (u32 index = 0; index < 4096; index += 37) {
            u32 const member = (index & 0xffU) % w;
            for (u32 worker = 0; worker < w; ++worker) {
                EXPECT_EQ(PeerTable::steers_to(index, worker, w), worker == member);
            }
        }
        EXPECT_EQ(PeerTable::owner_of(PeerId{5}, w), 5 % w);
    }
}

TEST(PeerTableTest, IndexTableSizeKeepsEachOwnersShareAQuarterFull)
{
    using session::SessionTable;
    EXPECT_EQ(index_table_live_for(64, 1), SessionTable::indices_needed(64));
    EXPECT_EQ(index_table_live_for(64, 4), 320U); // 5 x 16 peers x 256 / 64
    EXPECT_EQ(index_table_live_for(64, 3), 332U); // 5 x 22 x 256 / 85, rounded up
    EXPECT_EQ(index_table_live_for(1, 1), 64U);   // at least 256 slots
    EXPECT_GE(index_table_live_for(64, 64), 5U * 1 * 256 / 4);
}

// Every peer takes all the indices it can hold at once, through the owner
// filter, in a table sized by index_table_live_for: no allocation fails.
TEST(PeerTableTest, FilteredAllocationNeverRunsOutAtFullLoad)
{
    std::array<u8, 32> seed{};
    seed[0] = 7;
    testing::DeterministicRandom rng(seed);
    for (u32 const w : {1U, 2U, 3U, 4U, 7U, 16U, 64U}) {
        for (usize const peers : {usize{1}, usize{64}, usize{200}}) {
            session::IndexTable table(index_table_live_for(peers, w), rng);
            struct Ctx {
                u32 owner;
                u32 workers;
            };
            for (usize p = 0; p < peers; ++p) {
                Ctx const ctx{.owner = PeerTable::owner_of(PeerId{static_cast<u32>(p)}, w),
                              .workers = w};
                session::IndexFilter const filter{
                    .accepts =
                        [](void const* c, u32 index) noexcept {
                            auto const& k = *static_cast<Ctx const*>(c);
                            return PeerTable::steers_to(index, k.owner, k.workers);
                        },
                    .ctx = &ctx};
                for (usize k = 0; k < session::SessionTable::indices_per_peer; ++k) {
                    auto const index = table.allocate(filter);
                    if (!index) {
                        FAIL() << "W=" << w << " peers=" << peers;
                    }
                    EXPECT_TRUE(PeerTable::steers_to(*index, ctx.owner, w));
                }
            }
        }
    }
}

session::IpPrefix prefix(std::string_view text)
{
    auto const p = session::IpPrefix::parse(text);
    if (!p) {
        ADD_FAILURE() << "bad prefix " << text;
        return {};
    }
    return *p;
}

TEST(RouteTableTest, LongestPrefixWins)
{
    RouteTable routes;
    routes.add(prefix("10.0.0.0/8"), PeerId{1});
    routes.add(prefix("10.1.0.0/16"), PeerId{2});
    routes.add(prefix("fd00::/64"), PeerId{3});
    routes.finish();
    std::array<u8, 4> const a{10, 1, 2, 3};
    std::array<u8, 4> const b{10, 2, 2, 3};
    std::array<u8, 4> const c{11, 0, 0, 1};
    EXPECT_EQ(routes.lookup(proto::IpFamily::v4, a), PeerId{2});
    EXPECT_EQ(routes.lookup(proto::IpFamily::v4, b), PeerId{1});
    EXPECT_EQ(routes.lookup(proto::IpFamily::v4, c), std::nullopt);
    std::array<u8, 16> v6{0xfd};
    v6[15] = 9;
    EXPECT_EQ(routes.lookup(proto::IpFamily::v6, v6), PeerId{3});
}

TEST(TickTest, TicksCompareAcrossWrap)
{
    EXPECT_TRUE(tick_after(5, 4));
    EXPECT_FALSE(tick_after(4, 4));
    EXPECT_TRUE(tick_after(2, 0xffffffffU)); // wrapped
    MonoTime const now{i64{1000} << rt::timer_tick_shift};
    EXPECT_EQ(tick_of(now), 1000U);
    EXPECT_EQ(time_of_tick(now, 998).ns, i64{998} << rt::timer_tick_shift);
    EXPECT_EQ(time_of_tick(now, 1000).ns, now.ns);
}

// Decision 0048 (VM check bug 1): the first send after a receive replaces
// the never_tick start value, so the stale rule can see it.
TEST(TickTest, FirstSendAfterReceiveReplacesNever)
{
    MonoTime const start{i64{1000} << rt::timer_tick_shift};
    u32 const never = never_tick(start);
    u32 const t = tick_of(start);
    EXPECT_TRUE(restarts_tx_first(never, never, t + 1));  // nothing received yet
    EXPECT_TRUE(restarts_tx_first(never, t + 5, t + 6));  // received, then sent
    EXPECT_FALSE(restarts_tx_first(t + 6, t + 5, t + 7)); // still the first since rx
    EXPECT_TRUE(restarts_tx_first(t + 6, t + 8, t + 9));  // a receive since
    EXPECT_TRUE(restarts_tx_first(t + 5, t + 5, t + 6));  // same tick as the receive
}

} // namespace
} // namespace styx::engine
