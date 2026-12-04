// Check K3 (feature 2 §0, §3.4; decision 0023): a TUN device opened with
// IFF_MULTI_QUEUE and W queue fds spreads transmitted flows across the
// queues and keeps each flow on one queue. Also records what decides the
// queue: the kernel's "automq" choice (a flow goes to the queue that last
// wrote a packet of the same flow, else its hash scaled to the queue
// count). Runs in its own network namespace (root, label netns).

#include "netns_env.hpp"

#include "styx/core/types.hpp"
#include "styx/os/fd.hpp"
#include "styx/os/tun.hpp"

#include <gtest/gtest.h>

#include <linux/if.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/types.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <map>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace styx::netns_engine {
namespace {

constexpr u32 queues = 4;
constexpr char const* tun_name = "k3tun0";
constexpr u32 local_ip = 0x0ac80001;  // 10.200.0.1, the TUN's address
constexpr u32 remote_ip = 0x0ac80002; // 10.200.0.2, "through the tunnel"
constexpr u16 remote_port = 9000;

void set_ipv4(char const* name, u32 addr, u32 mask)
{
    os::Fd const s(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
    ASSERT_TRUE(s.valid());
    ifreq ifr{};
    std::memcpy(static_cast<void*>(&ifr.ifr_name[0]), name, std::strlen(name));
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(addr);
    static_assert(sizeof sin <= sizeof ifr.ifr_addr);
    std::memcpy(&ifr.ifr_addr, &sin, sizeof sin); // NOLINT(*-union-access): the ioctl API
    // NOLINTBEGIN(cppcoreguidelines-pro-type-vararg): ioctl(2) is variadic
    ASSERT_EQ(::ioctl(s.get(), SIOCSIFADDR, &ifr), 0) << "errno " << errno;
    sin.sin_addr.s_addr = htonl(mask);
    std::memcpy(&ifr.ifr_addr, &sin, sizeof sin); // NOLINT(*-union-access): the ioctl API
    ASSERT_EQ(::ioctl(s.get(), SIOCSIFNETMASK, &ifr), 0) << "errno " << errno;
    // NOLINTEND(cppcoreguidelines-pro-type-vararg)
}

struct Device {
    std::vector<os::Fd> q;
};

Device open_device()
{
    Device d;
    for (u32 i = 0; i < queues; ++i) {
        auto fd = os::open_tun_queue(tun_name, true);
        EXPECT_TRUE(fd.has_value()) << (fd ? "" : fd.error().call) << " " << fd.error().code;
        d.q.push_back(std::move(*fd));
    }
    auto const up = os::set_mtu_and_up(tun_name, 1420);
    EXPECT_TRUE(up.has_value());
    set_ipv4(tun_name, local_ip, 0xffffff00);
    return d;
}

// The UDP source port of an IPv4/UDP packet read from the TUN, or 0.
u16 source_port(std::span<u8 const> p)
{
    if (p.size() < 28 || (p[0] >> 4) != 4 || p[9] != IPPROTO_UDP) {
        return 0;
    }
    usize const ihl = usize{p[0] & 0xfU} * 4;
    return static_cast<u16>((p[ihl] << 8) | p[ihl + 1]);
}

// Reads every packet waiting on the queues: source port -> queues seen,
// and per-queue counts.
std::map<u16, std::set<u32>> drain(Device const& d, std::array<u64, queues>& per_queue)
{
    std::map<u16, std::set<u32>> seen;
    for (int idle = 0; idle < 3;) {
        std::vector<pollfd> fds;
        fds.reserve(d.q.size());
        for (auto const& f : d.q) {
            fds.push_back(pollfd{.fd = f.get(), .events = POLLIN, .revents = 0});
        }
        if (::poll(fds.data(), fds.size(), 100) <= 0) {
            ++idle;
            continue;
        }
        for (u32 i = 0; i < queues; ++i) {
            std::array<u8, 2048> buf{};
            for (;;) {
                auto const n = os::read_packet(d.q.at(i).get(), buf);
                if (!n || *n == 0) {
                    break;
                }
                if (u16 const sp = source_port(std::span(buf).first(*n)); sp != 0) {
                    seen[sp].insert(i);
                    ++per_queue.at(i);
                }
            }
        }
    }
    return seen;
}

os::Fd udp_from(u16 port)
{
    os::Fd s(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
    EXPECT_TRUE(s.valid());
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(local_ip);
    EXPECT_EQ(::bind(s.get(), sa(a), sizeof a), 0) << "errno " << errno;
    return s;
}

void send_flow(os::Fd const& s, int packets)
{
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(remote_port);
    to.sin_addr.s_addr = htonl(remote_ip);
    std::array<u8, 64> payload{};
    for (int i = 0; i < packets; ++i) {
        ASSERT_EQ(::sendto(s.get(), payload.data(), payload.size(), 0, sa(to), sizeof to),
                  static_cast<ssize_t>(payload.size()))
            << "errno " << errno;
    }
}

// An IPv4/UDP packet remote:9000 -> local:dport, as a worker would write a
// decrypted packet into its queue.
std::vector<u8> reply_packet(u16 dport)
{
    std::vector<u8> p(28 + 8, 0);
    p[0] = 0x45;
    p[3] = static_cast<u8>(p.size());
    p[8] = 64;
    p[9] = IPPROTO_UDP;
    for (u32 i = 0; i < 4; ++i) {
        p[12 + i] = static_cast<u8>(remote_ip >> (24 - (8 * i)));
        p[16 + i] = static_cast<u8>(local_ip >> (24 - (8 * i)));
    }
    u32 sum = 0;
    for (usize i = 0; i < 20; i += 2) {
        sum += static_cast<u32>((p[i] << 8) | p[i + 1]);
    }
    while (sum > 0xffff) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    p[10] = static_cast<u8>(~sum >> 8);
    p[11] = static_cast<u8>(~sum);
    p[20] = remote_port >> 8;
    p[21] = remote_port & 0xff;
    p[22] = static_cast<u8>(dport >> 8);
    p[23] = static_cast<u8>(dport);
    p[25] = 16; // UDP length; checksum 0 (none)
    return p;
}

TEST(MultiQueueTunK3, FlowsSpreadAcrossQueuesAndEachStaysOnOne)
{
    Device const d = open_device();
    constexpr u16 flows = 64;
    std::vector<os::Fd> socks;
    socks.reserve(flows);
    for (u16 f = 0; f < flows; ++f) {
        socks.push_back(udp_from(static_cast<u16>(20000 + f)));
    }
    for (int round = 0; round < 5; ++round) {
        for (auto const& s : socks) {
            send_flow(s, 4);
        }
    }
    std::array<u64, queues> per_queue{};
    auto const seen = drain(d, per_queue);
    ASSERT_EQ(seen.size(), flows) << "flows lost on the way to the TUN";
    for (auto const& [port, qs] : seen) {
        EXPECT_EQ(qs.size(), 1U) << "flow from port " << port << " used " << qs.size() << " queues";
    }
    usize used = 0;
    std::string dist;
    for (u32 i = 0; i < queues; ++i) {
        used += per_queue.at(i) > 0 ? 1 : 0;
        dist += " q" + std::to_string(i) + "=" + std::to_string(per_queue.at(i));
    }
    std::cout << "[ report   ] 64 flows x 20 packets over " << queues << " queues:" << dist << '\n';
    EXPECT_GE(used, 3U) << "64 flows did not spread over the queues:" << dist;
}

// What decides the queue (recorded, decision 0023): after a queue writes a
// packet of a flow into the kernel, does that flow's transmit traffic move
// to the writing queue? Asserts only that each flow still stays on one
// queue at a time; the answer is reported.
TEST(MultiQueueTunK3, ReportsWhetherAFlowFollowsTheQueueThatWroteIt)
{
    Device const d = open_device();
    constexpr u16 flows = 16;
    std::vector<os::Fd> socks;
    socks.reserve(flows);
    for (u16 f = 0; f < flows; ++f) {
        socks.push_back(udp_from(static_cast<u16>(30000 + f)));
        send_flow(socks.back(), 3);
    }
    std::array<u64, queues> per_queue{};
    auto const before = drain(d, per_queue);
    ASSERT_EQ(before.size(), flows);

    // Write each flow's reply into the queue after the one it used.
    std::map<u16, u32> wrote;
    for (auto const& [port, qs] : before) {
        u32 const q = (*qs.begin() + 1) % queues;
        auto const pkt = reply_packet(port);
        auto const ok = os::write_packet(d.q.at(q).get(), pkt);
        ASSERT_TRUE(ok.value_or(false));
        wrote[port] = q;
    }
    for (auto const& s : socks) {
        send_flow(s, 3);
    }
    per_queue = {};
    auto const after = drain(d, per_queue);
    ASSERT_EQ(after.size(), flows);
    usize followed = 0;
    for (auto const& [port, qs] : after) {
        EXPECT_EQ(qs.size(), 1U) << "flow from port " << port;
        followed += qs.contains(wrote[port]) ? 1 : 0;
    }
    std::cout << "[ report   ] after a reply was written on another queue, " << followed << " of "
              << flows << " flows moved to the writing queue\n";
}

} // namespace
} // namespace styx::netns_engine
