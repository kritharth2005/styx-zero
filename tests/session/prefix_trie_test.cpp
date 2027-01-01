// Feature 5 §6.2, §11.1: the allowed-IPs trie against a linear reference.
#include "styx/session/prefix_trie.hpp"

#include "styx/core/types.hpp"
#include "styx/proto/messages.hpp"
#include "styx/session/allowed_ips.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/rcu.hpp"

#include <arpa/inet.h>
#include <sys/socket.h>

#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <optional>
#include <random>
#include <span>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace styx::session {
namespace {

using proto::IpFamily;

IpPrefix pfx(std::string_view text)
{
    auto p = IpPrefix::parse(text);
    EXPECT_TRUE(p.has_value()) << text;
    return p.value_or(IpPrefix{});
}

std::optional<u32> find(PrefixTrie const& t, char const* addr)
{
    std::array<u8, 16> a{};
    bool const v4 = inet_pton(AF_INET, addr, a.data()) == 1;
    if (!v4) {
        EXPECT_EQ(inet_pton(AF_INET6, addr, a.data()), 1) << addr;
    }
    RcuReadLock const lock;
    auto const p = t.lookup(v4 ? IpFamily::v4 : IpFamily::v6, std::span(a).first(v4 ? 4 : 16));
    if (!p) {
        return std::nullopt;
    }
    return static_cast<u32>(*p);
}

TEST(PrefixTrieTest, LongestPrefixWinsPerFamily)
{
    RcuThread const rcu;
    PrefixTrie t;
    ASSERT_TRUE(t.insert(pfx("10.0.0.0/8"), PeerId{1}));
    ASSERT_TRUE(t.insert(pfx("10.1.0.0/16"), PeerId{2}));
    ASSERT_TRUE(t.insert(pfx("10.1.2.3/32"), PeerId{3}));
    ASSERT_TRUE(t.insert(pfx("0.0.0.0/0"), PeerId{4}));
    ASSERT_TRUE(t.insert(pfx("fd00::/8"), PeerId{5}));
    ASSERT_TRUE(t.insert(pfx("fd00:1::/32"), PeerId{6}));
    EXPECT_EQ(find(t, "10.9.9.9"), 1U);
    EXPECT_EQ(find(t, "10.1.9.9"), 2U);
    EXPECT_EQ(find(t, "10.1.2.3"), 3U);
    EXPECT_EQ(find(t, "10.1.2.4"), 2U);
    EXPECT_EQ(find(t, "192.0.2.1"), 4U);
    EXPECT_EQ(find(t, "fd00:1::1"), 6U);
    EXPECT_EQ(find(t, "fd00:2::1"), 5U);
    EXPECT_EQ(find(t, "2001:db8::1"), std::nullopt);
}

TEST(PrefixTrieTest, ReinsertMovesAndRemoveFallsBackToCoveringPrefix)
{
    RcuThread const rcu;
    PrefixTrie t;
    ASSERT_TRUE(t.insert(pfx("10.0.0.0/8"), PeerId{1}));
    ASSERT_TRUE(t.insert(pfx("10.1.0.0/16"), PeerId{2}));
    ASSERT_TRUE(t.insert(pfx("10.1.0.0/16"), PeerId{3}));
    EXPECT_EQ(find(t, "10.1.0.1"), 3U);
    EXPECT_TRUE(t.prefixes_of(PeerId{2}).empty());
    EXPECT_TRUE(t.remove(pfx("10.1.0.0/16")));
    EXPECT_FALSE(t.remove(pfx("10.1.0.0/16")));
    EXPECT_EQ(find(t, "10.1.0.1"), 1U);
    ASSERT_TRUE(t.insert(pfx("10.2.0.0/16"), PeerId{1}));
    ASSERT_TRUE(t.insert(pfx("fd00::/8"), PeerId{1}));
    EXPECT_EQ(t.prefixes_of(PeerId{1}).size(), 3U);
    EXPECT_EQ(t.remove_peer(PeerId{1}), 3U);
    EXPECT_EQ(find(t, "10.2.0.1"), std::nullopt);
    EXPECT_EQ(find(t, "fd00::1"), std::nullopt);
}

// A linear reference: the longest stored prefix that contains the address.
struct Reference {
    std::vector<std::pair<IpPrefix, u32>> entries;

    void insert(IpPrefix const& p, u32 peer)
    {
        for (auto& [q, v] : entries) {
            if (q.family == p.family && q.bits == p.bits && q.address == p.address) {
                v = peer;
                return;
            }
        }
        entries.emplace_back(p, peer);
    }
    bool remove(IpPrefix const& p)
    {
        for (auto it = entries.begin(); it != entries.end(); ++it) {
            if (it->first.family == p.family && it->first.bits == p.bits &&
                it->first.address == p.address) {
                entries.erase(it);
                return true;
            }
        }
        return false;
    }
    [[nodiscard]] std::optional<u32> lookup(IpFamily f, std::span<u8 const> a) const
    {
        int best = -1;
        std::optional<u32> out;
        for (auto const& [q, v] : entries) {
            if (q.contains(f, a) && q.bits > best) {
                best = q.bits;
                out = v;
            }
        }
        return out;
    }
};

IpPrefix random_prefix(std::mt19937& rng, IpFamily f)
{
    IpPrefix p;
    p.family = f;
    u32 const max = f == IpFamily::v4 ? 32 : 128;
    // Few distinct leading bytes, so prefixes nest and share paths.
    p.bits = static_cast<u8>(rng() % (max + 1));
    usize const bytes = max / 8;
    for (usize i = 0; i < bytes; ++i) {
        p.address.at(i) = static_cast<u8>(i < 2 ? rng() % 4 : rng());
    }
    for (usize i = 0; i < 16; ++i) {
        usize const bit = i * 8;
        if (bit >= p.bits) {
            p.address.at(i) = 0;
        } else if (bit + 8 > p.bits) {
            p.address.at(i) &= static_cast<u8>(0xFFU << (8 - (p.bits - bit)));
        }
    }
    return p;
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
TEST(PrefixTrieTest, RandomOperationsMatchTheLinearReference)
{
    RcuThread const rcu;
    std::mt19937 rng(62); // NOLINT(cert-msc32-c,cert-msc51-cpp): fixed seed, reproducible
    for (int round = 0; round < 40; ++round) {
        PrefixTrie t;
        Reference ref;
        for (int op = 0; op < 400; ++op) {
            IpFamily const f = rng() % 2 == 0 ? IpFamily::v4 : IpFamily::v6;
            IpPrefix p = random_prefix(rng, f);
            if (!ref.entries.empty() && rng() % 3 == 0) {
                p = ref.entries[rng() % ref.entries.size()].first;
            }
            u32 const r = static_cast<u32>(rng() % 10);
            if (r < 6) {
                u32 const peer = static_cast<u32>(rng() % 8);
                ASSERT_TRUE(t.insert(p, PeerId{peer}));
                ref.insert(p, peer);
            } else if (r < 9) {
                ASSERT_EQ(t.remove(p), ref.remove(p));
            } else {
                u32 const peer = static_cast<u32>(rng() % 8);
                usize n = 0;
                for (auto it = ref.entries.begin(); it != ref.entries.end();) {
                    if (it->second == peer) {
                        it = ref.entries.erase(it);
                        ++n;
                    } else {
                        ++it;
                    }
                }
                ASSERT_EQ(t.remove_peer(PeerId{peer}), n);
            }
            for (int q = 0; q < 8; ++q) {
                IpFamily const qf = rng() % 2 == 0 ? IpFamily::v4 : IpFamily::v6;
                IpPrefix const near = rng() % 2 == 0 && !ref.entries.empty()
                                          ? ref.entries[rng() % ref.entries.size()].first
                                          : random_prefix(rng, qf);
                std::array<u8, 16> a = near.address;
                for (usize i = near.bits / 8; i < a.size(); ++i) {
                    a.at(i) = static_cast<u8>(a.at(i) | (rng() & 0xFFU));
                }
                usize const len = near.family == IpFamily::v4 ? 4 : 16;
                RcuReadLock const lock;
                auto const got = t.lookup(near.family, std::span(a).first(len));
                auto const want = ref.lookup(near.family, std::span(a).first(len));
                ASSERT_EQ(got.has_value(), want.has_value()) << "round " << round << " op " << op;
                if (got && want) {
                    ASSERT_EQ(static_cast<u32>(*got), *want) << "round " << round << " op " << op;
                }
            }
        }
    }
}

// Readers look up while the control thread churns more specific prefixes
// under a fixed /8: every answer is the /8's peer or a churned one (TSan).
TEST(PrefixTrieTest, ConcurrentReadersDuringChurn)
{
    RcuThread const rcu;
    PrefixTrie t;
    ASSERT_TRUE(t.insert(pfx("10.0.0.0/8"), PeerId{1}));
    std::atomic<bool> stop{false};
    std::atomic<u64> bad{0};
    std::atomic<u64> reads{0};
    auto reader = [&](u32 seed) {
        RcuThread const me;
        std::mt19937 rng(seed);
        while (!stop.load(std::memory_order_relaxed)) {
            std::array<u8, 4> a{10, static_cast<u8>(rng() % 4), static_cast<u8>(rng()),
                                static_cast<u8>(rng())};
            RcuReadLock const lock;
            auto const p = t.lookup(IpFamily::v4, a);
            if (!p || static_cast<u32>(*p) == 0 || static_cast<u32>(*p) > 3) {
                bad.fetch_add(1, std::memory_order_relaxed);
            }
            reads.fetch_add(1, std::memory_order_relaxed);
        }
    };
    std::thread r1(reader, 1);
    std::thread r2(reader, 2);
    std::mt19937 rng(3); // NOLINT(cert-msc32-c,cert-msc51-cpp): fixed seed, reproducible
    for (int i = 0; i < 20'000; ++i) {
        IpPrefix p = pfx("10.0.0.0/8");
        p.bits = static_cast<u8>(9 + (rng() % 24));
        p.address.at(1) = static_cast<u8>(rng() % 4);
        p.address.at(2) = static_cast<u8>(rng());
        p.address.at(3) = static_cast<u8>(rng());
        for (usize b = 0; b < 4; ++b) {
            usize const bit = b * 8;
            if (bit >= p.bits) {
                p.address.at(b) = 0;
            } else if (bit + 8 > p.bits) {
                p.address.at(b) &= static_cast<u8>(0xFFU << (8 - (p.bits - bit)));
            }
        }
        if (rng() % 2 == 0) {
            ASSERT_TRUE(t.insert(p, PeerId{static_cast<u32>(2 + (rng() % 2))}));
        } else {
            (void)t.remove(p);
        }
    }
    stop.store(true);
    r1.join();
    r2.join();
    EXPECT_EQ(bad.load(), 0U);
    EXPECT_GT(reads.load(), 0U);
}

} // namespace
} // namespace styx::session
