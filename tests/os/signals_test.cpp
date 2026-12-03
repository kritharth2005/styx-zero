#include "styx/os/signals.hpp"

#include <signal.h> // NOLINT(modernize-deprecated-headers): pthread_sigmask, sigaction are POSIX

#include <gtest/gtest.h>

#include <csignal>

namespace styx::os {
namespace {

// ctest runs every test in its own process, so changing this thread's
// signal mask affects nothing else.

TEST(SignalsTest, BlockAllSignalsBlocksEverything)
{
    ASSERT_TRUE(block_all_signals().has_value());
    sigset_t now; // NOLINT(misc-include-cleaner): glibc maps it to a bits/ header
    ASSERT_EQ(::pthread_sigmask(SIG_BLOCK, nullptr, &now), 0);
    for (int const s : {SIGTERM, SIGINT, SIGHUP, SIGPIPE, SIGUSR1, SIGQUIT}) {
        EXPECT_EQ(::sigismember(&now, s), 1) << s;
    }
}

TEST(SignalsTest, SignalFdDeliversBlockedSignals)
{
    ASSERT_TRUE(block_all_signals().has_value());
    auto fd = SignalFd::create({SIGTERM, SIGHUP});
    ASSERT_TRUE(fd.has_value());
    ASSERT_EQ(::raise(SIGHUP), 0);
    ASSERT_EQ(::raise(SIGTERM), 0);
    // Standard signals are delivered lowest number first.
    EXPECT_EQ(fd->wait(), SIGHUP);
    EXPECT_EQ(fd->wait(), SIGTERM);
}

TEST(SignalsTest, IgnoredSigpipeIsDiscarded)
{
    ASSERT_TRUE(ignore_sigpipe().has_value());
    struct sigaction sa{};
    ASSERT_EQ(::sigaction(SIGPIPE, nullptr, &sa), 0);
    EXPECT_EQ(sa.sa_handler, SIG_IGN); // NOLINT(cppcoreguidelines-pro-type-union-access)
}

} // namespace
} // namespace styx::os
