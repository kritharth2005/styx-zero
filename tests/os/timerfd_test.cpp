#include "styx/os/timerfd.hpp"

#include "styx/core/time.hpp"
#include "styx/os/clock.hpp"

#include <sys/poll.h>

#include <gtest/gtest.h>

#include <utility>

namespace styx::os {
namespace {

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): named at every call
bool readable(int fd, int timeout_ms)
{
    pollfd p{.fd = fd, .events = POLLIN, .revents = 0};
    return ::poll(&p, 1, timeout_ms) == 1 && (p.revents & POLLIN) != 0;
}

TEST(TimerFdTest, StartsDisarmed)
{
    auto t = TimerFd::create();
    ASSERT_TRUE(t.has_value());
    EXPECT_FALSE(readable(t->fd(), 0));
    EXPECT_EQ(t->drain(), 0U);
}

TEST(TimerFdTest, FiresAtAnAbsoluteBoottime)
{
    auto t = TimerFd::create();
    ASSERT_TRUE(t.has_value());
    MonoTime const at = boottime_now() + (20 * ns_per_ms);
    t->arm_at(at);
    EXPECT_FALSE(readable(t->fd(), 0));
    ASSERT_TRUE(readable(t->fd(), 5000));
    EXPECT_GE(boottime_now(), at); // never early
    EXPECT_EQ(t->drain(), 1U);
    EXPECT_EQ(t->drain(), 0U); // one-shot
}

TEST(TimerFdTest, PastTimeFiresAtOnceAndDisarmCancels)
{
    auto t = TimerFd::create();
    ASSERT_TRUE(t.has_value());
    t->arm_at(MonoTime{0});
    EXPECT_TRUE(readable(t->fd(), 1000));
    EXPECT_EQ(t->drain(), 1U);
    t->arm_at(boottime_now() + (10 * ns_per_ms));
    t->disarm();
    EXPECT_FALSE(readable(t->fd(), 50));
}

TEST(TimerFdTest, ReArmingReplacesTheEarlierTime)
{
    auto t = TimerFd::create();
    ASSERT_TRUE(t.has_value());
    t->arm_at(boottime_now() + (10 * ns_per_ms));
    t->arm_at(boottime_now() + (3600 * ns_per_s));
    EXPECT_FALSE(readable(t->fd(), 50));
    TimerFd const moved(std::move(*t));
    moved.arm_at(MonoTime{1});
    EXPECT_TRUE(readable(moved.fd(), 1000));
}

} // namespace
} // namespace styx::os
