#include "styx/os/udp.hpp"

#include "styx/core/types.hpp"
#include "styx/os/fd.hpp"

#include <netinet/in.h>
#include <sys/socket.h>

#include <gtest/gtest.h>

#include <array>
#include <span>

namespace styx::os {
namespace {

// The socket's own address, as a peer reaches it over IPv4 loopback.
sockaddr_in6 loopback_of(Fd const& fd)
{
    sockaddr_in6 bound{};
    socklen_t len = sizeof bound;
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): the sockets API
    EXPECT_EQ(::getsockname(fd.get(), reinterpret_cast<sockaddr*>(&bound), &len), 0);
    sockaddr_in v4{};
    v4.sin_family = AF_INET;
    v4.sin_port = bound.sin6_port;
    v4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return mapped(v4);
}

// A fresh socket has dropped nothing.
TEST(UdpTest, SocketDropsStartsAtZero)
{
    auto const fd = open_udp_reuseport(UdpOptions{});
    ASSERT_TRUE(fd.has_value());
    auto const drops = socket_drops(fd->get());
    ASSERT_TRUE(drops.has_value()) << drops.error().call;
    EXPECT_EQ(*drops, 0U);
}

// Datagrams that arrive while the receive buffer is full are dropped by the
// kernel before anyone reads them; socket_drops counts them (decision 0028).
TEST(UdpTest, SocketDropsCountsAFullReceiveBuffer)
{
    // The kernel's minimum buffer holds a handful of 1,000-byte datagrams.
    auto const fd = open_udp_reuseport(UdpOptions{.buffer_bytes = 1});
    ASSERT_TRUE(fd.has_value());
    sockaddr_in6 const self = loopback_of(*fd);
    std::array<u8, 1000> payload{};
    constexpr int sent = 200;
    for (int i = 0; i < sent; ++i) {
        ASSERT_TRUE(send_one(fd->get(), payload, self));
    }
    auto const drops = socket_drops(fd->get());
    ASSERT_TRUE(drops.has_value()) << drops.error().call;
    EXPECT_GT(*drops, 0U);
    EXPECT_LT(*drops, static_cast<u32>(sent)); // some fit
}

} // namespace
} // namespace styx::os
