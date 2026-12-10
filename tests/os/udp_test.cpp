#include "styx/os/udp.hpp"

#include "styx/core/types.hpp"
#include "styx/os/fd.hpp"

#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h> // IWYU pragma: keep (struct iovec)

#include <gtest/gtest.h>

#include <array>
#include <span>
#include <vector>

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
    auto const fd = open_udp_reuseport(UdpOptions{.recv_buffer = 1});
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

// Feature 4 §8.1: the sizes asked for are in effect (doubled by the kernel);
// unprivileged, the forced call falls back to the capped one.
TEST(UdpTest, SocketBuffersAreSetAndReadBack)
{
    constexpr int asked = 64 << 10; // under the default rmem_max and wmem_max
    auto const fd = open_udp_reuseport(UdpOptions{.recv_buffer = asked, .send_buffer = asked});
    ASSERT_TRUE(fd.has_value());
    auto const b = socket_buffers(fd->get());
    ASSERT_TRUE(b.has_value());
    EXPECT_EQ(b->recv, 2U * asked);
    EXPECT_EQ(b->send, 2U * asked);
}

// Feature 4 §2.2: a GSO send over loopback arrives as one GRO receive.
TEST(UdpTest, GsoSendArrivesAsOneGroReceive)
{
    auto const tx = open_udp_reuseport(UdpOptions{});
    auto const rx = open_udp_reuseport(UdpOptions{});
    ASSERT_TRUE(tx.has_value() && rx.has_value());
    if (!udp_gso_supported(tx->get()) || !set_udp_gro(rx->get(), true)) {
        GTEST_SKIP() << "kernel without UDP GSO or GRO";
    }
    sockaddr_in6 to = loopback_of(*rx);
    constexpr usize seg = 100;
    constexpr usize len = (4 * seg) + 50; // four full segments and a short one
    std::vector<u8> payload(len);
    for (usize i = 0; i < len; ++i) {
        payload.at(i) = static_cast<u8>(i);
    }
    iovec out{.iov_base = payload.data(), .iov_len = len}; // NOLINT(misc-include-cleaner)
    msghdr h{};
    h.msg_name = &to;
    h.msg_namelen = sizeof to;
    h.msg_iov = &out;
    h.msg_iovlen = 1;
    std::array<u8, gso_cmsg_space> ctl{};
    set_udp_segment(h, ctl, static_cast<u16>(seg));
    ASSERT_EQ(::sendmsg(tx->get(), &h, 0), static_cast<ssize_t>(len));

    std::vector<u8> in(65535);
    iovec iov{.iov_base = in.data(), .iov_len = in.size()}; // NOLINT(misc-include-cleaner)
    std::array<u8, gro_cmsg_space> rctl{};
    msghdr r{};
    r.msg_iov = &iov;
    r.msg_iovlen = 1;
    r.msg_control = rctl.data();
    r.msg_controllen = rctl.size();
    ASSERT_EQ(::recvmsg(rx->get(), &r, 0), static_cast<ssize_t>(len));
    EXPECT_EQ(gro_segment_size(r), seg);
    in.resize(len);
    EXPECT_EQ(in, payload);

    // No control message: a single datagram.
    msghdr const none{};
    EXPECT_EQ(gro_segment_size(none), 0U);
}

} // namespace
} // namespace styx::os
