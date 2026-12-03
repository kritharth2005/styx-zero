#include "styx/os/eventfd.hpp"

#include <sys/poll.h>

#include <gtest/gtest.h>

#include <thread>
#include <utility>

namespace styx::os {
namespace {

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): named at every call
bool readable(int fd, int timeout_ms)
{
    pollfd p{.fd = fd, .events = POLLIN, .revents = 0};
    return ::poll(&p, 1, timeout_ms) == 1 && (p.revents & POLLIN) != 0;
}

TEST(EventFdTest, StartsQuiet)
{
    auto ev = EventFd::create();
    ASSERT_TRUE(ev.has_value());
    EXPECT_FALSE(readable(ev->fd(), 0));
    EXPECT_FALSE(ev->drain());
}

TEST(EventFdTest, SignalMakesReadableAndDrainClears)
{
    auto ev = EventFd::create();
    ASSERT_TRUE(ev.has_value());
    ev->signal();
    ev->signal(); // coalesces: one drain clears both
    EXPECT_TRUE(readable(ev->fd(), 0));
    EXPECT_TRUE(ev->drain());
    EXPECT_FALSE(readable(ev->fd(), 0));
    EXPECT_FALSE(ev->drain());
}

TEST(EventFdTest, WakesAnotherThread)
{
    auto ev = EventFd::create();
    ASSERT_TRUE(ev.has_value());
    std::thread t([&] { ev->signal(); });
    EXPECT_TRUE(readable(ev->fd(), 5000));
    t.join();
    EXPECT_TRUE(ev->drain());
}

TEST(EventFdTest, MovesKeepTheDescriptor)
{
    auto ev = EventFd::create();
    ASSERT_TRUE(ev.has_value());
    int const raw = ev->fd();
    EventFd const moved(std::move(*ev));
    EXPECT_EQ(moved.fd(), raw);
    moved.signal();
    EXPECT_TRUE(moved.drain());
}

} // namespace
} // namespace styx::os
