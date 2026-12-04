#pragma once

// Test-only: runs a gtest binary in a network namespace of its own, with
// the loopback interface up. Needs root (CAP_SYS_ADMIN, CAP_NET_ADMIN), so
// these tests carry the ctest label "netns".

#include "styx/os/tun.hpp"

#include <gtest/gtest.h>

#include <sched.h>
#include <sys/socket.h>

#include <cerrno>

namespace styx::netns_engine {

class OwnNetns : public ::testing::Environment {
public:
    void SetUp() override
    {
        ASSERT_EQ(::unshare(CLONE_NEWNET), 0)
            << "unshare(CLONE_NEWNET): errno " << errno << " (run as root)";
        auto const up = os::set_mtu_and_up("lo", 65536);
        ASSERT_TRUE(up.has_value()) << up.error().call;
    }
};

// The sockets API takes a generic address pointer.
template <typename T>
sockaddr const* sa(T const& a) noexcept
{
    return reinterpret_cast<sockaddr const*>(&a); // NOLINT(*-reinterpret-cast): see above
}

} // namespace styx::netns_engine
