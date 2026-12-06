#include "styx/rt/seqlock.hpp"

#include "styx/core/types.hpp"

#include <netinet/in.h>
#include <sys/socket.h>

#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <cstring>
#include <thread>
#include <vector>

namespace styx::rt {
namespace {

static_assert(sizeof(sockaddr_in6) == 28);
static_assert(SeqLock<sockaddr_in6>::words == 4); // §7: four 64-bit words

// An endpoint whose every field is derived from `k`, so a reader can tell
// whether all 28 bytes came from the same write.
sockaddr_in6 endpoint(u32 k)
{
    sockaddr_in6 a{};
    a.sin6_family = AF_INET6;
    a.sin6_port = static_cast<u16>(k);
    a.sin6_flowinfo = k;
    std::array<u8, 16> addr{};
    for (usize i = 0; i < addr.size(); ++i) {
        addr.at(i) = static_cast<u8>(k >> (8 * (i % 4)));
    }
    std::memcpy(&a.sin6_addr, addr.data(), addr.size());
    a.sin6_scope_id = ~k;
    return a;
}

bool consistent(sockaddr_in6 const& a)
{
    sockaddr_in6 const want = endpoint(a.sin6_flowinfo);
    return std::memcmp(&a, &want, sizeof a) == 0;
}

TEST(SeqLockTest, ReadsWhatWasWritten)
{
    SeqLock<sockaddr_in6> lock(endpoint(1));
    sockaddr_in6 const first = lock.load();
    EXPECT_TRUE(consistent(first));
    EXPECT_EQ(first.sin6_flowinfo, 1U);
    lock.store(endpoint(0xA1B2C3D4));
    sockaddr_in6 const second = lock.load();
    sockaddr_in6 const want = endpoint(0xA1B2C3D4);
    EXPECT_EQ(std::memcmp(&second, &want, sizeof second), 0);
}

TEST(SeqLockTest, OwnsItsCacheLine)
{
    EXPECT_EQ(alignof(SeqLock<sockaddr_in6>), 64U);
    EXPECT_EQ(sizeof(SeqLock<sockaddr_in6>), 64U);
}

// The M1 gate: one writer (the owner worker roaming the endpoint) and three
// readers (control and other workers). No reader may ever see a mix of two
// writes.
TEST(SeqLockStress, NoTornEndpointRead)
{
    constexpr u32 writes = 1'000'000;
    constexpr int readers = 3;
    SeqLock<sockaddr_in6> lock(endpoint(0));
    std::atomic<bool> done{false};
    std::array<u64, readers> torn{};
    std::array<u64, readers> changes{};

    std::vector<std::thread> ts;
    ts.reserve(readers);
    for (int r = 0; r < readers; ++r) {
        ts.emplace_back([&, r] {
            u32 last = 0;
            auto const idx = static_cast<usize>(r);
            while (!done.load(std::memory_order_relaxed)) {
                sockaddr_in6 const a = lock.load();
                if (!consistent(a)) {
                    ++torn.at(idx);
                }
                if (a.sin6_flowinfo != last) {
                    ++changes.at(idx);
                    last = a.sin6_flowinfo;
                }
            }
        });
    }
    for (u32 k = 1; k <= writes; ++k) {
        lock.store(endpoint(k));
    }
    done.store(true, std::memory_order_relaxed);
    for (auto& t : ts) {
        t.join();
    }
    for (int r = 0; r < readers; ++r) {
        auto const idx = static_cast<usize>(r);
        EXPECT_EQ(torn.at(idx), 0U) << "reader " << r;
        // The readers must have raced the writer, or the test proves nothing.
        EXPECT_GT(changes.at(idx), 0U) << "reader " << r;
    }
}

} // namespace
} // namespace styx::rt
