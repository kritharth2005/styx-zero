// Check K1 (feature 2 §0, §3; decision 0022) and its regression test:
// classic BPF on a SO_REUSEPORT group of dual-stack UDP sockets.
//   (a) the program sees the UDP payload at offset 0, so a data message goes
//       to member (receiver_index & 0xff) % W;
//   (b) an answer >= the group size falls back to the kernel's 4-tuple hash;
//   (c) a member's index is its bind order, fixed while no socket closes.
// Runs in its own network namespace (root, label netns).

#include "netns_env.hpp"

#include "styx/core/types.hpp"
#include "styx/os/fd.hpp"
#include "styx/os/reuseport_bpf.hpp"
#include "styx/os/udp.hpp"

#include <gtest/gtest.h>

#include <netinet/in.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace styx::netns_engine {
namespace {

// Each test uses its own ports, so groups never meet.
constexpr u16 base_port = 41000;
// receiver()'s answer when no member got the datagram within 1 s.
constexpr u32 lost = 999;

struct GroupSpec {
    u16 port = 0;
    u32 members = 0;
};

struct Group {
    u16 port = 0;
    std::vector<os::Fd> members;
};

// Binds the members in order, then attaches the §3.2 program to member 0.
Group open_group(GroupSpec const& spec)
{
    Group g{.port = spec.port, .members = {}};
    for (u32 i = 0; i < spec.members; ++i) {
        auto fd = os::open_udp_reuseport({.port = spec.port});
        EXPECT_TRUE(fd.has_value());
        g.members.push_back(fd ? std::move(*fd) : os::Fd());
    }
    auto const prog = os::steering_program(spec.members);
    auto const r = os::attach_reuseport_cbpf(g.members.at(0).get(), prog);
    EXPECT_TRUE(r.has_value()) << "SO_ATTACH_REUSEPORT_CBPF errno " << (r ? 0 : r.error().code);
    return g;
}

struct Client {
    os::Fd fd;
    int family = AF_INET;
};

// A loopback client of `family` bound to `src_port` (0: any).
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): a family constant and a port
Client client(int family, u16 src_port)
{
    Client c{.fd = os::Fd(::socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0)), .family = family};
    EXPECT_TRUE(c.fd.valid());
    int const one = 1;
    ::setsockopt(c.fd.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    int rc = 0;
    if (family == AF_INET) {
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(src_port);
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        rc = ::bind(c.fd.get(), sa(a), sizeof a);
    } else {
        sockaddr_in6 a{};
        a.sin6_family = AF_INET6;
        a.sin6_port = htons(src_port);
        a.sin6_addr = in6addr_loopback;
        rc = ::bind(c.fd.get(), sa(a), sizeof a);
    }
    EXPECT_EQ(rc, 0) << "bind errno " << errno;
    return c;
}

void send_to(Client const& c, Group const& g, std::vector<u8> const& msg)
{
    ssize_t n = 0;
    if (c.family == AF_INET) {
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(g.port);
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        n = ::sendto(c.fd.get(), msg.data(), msg.size(), 0, sa(a), sizeof a);
    } else {
        sockaddr_in6 a{};
        a.sin6_family = AF_INET6;
        a.sin6_port = htons(g.port);
        a.sin6_addr = in6addr_loopback;
        n = ::sendto(c.fd.get(), msg.data(), msg.size(), 0, sa(a), sizeof a);
    }
    ASSERT_EQ(n, static_cast<ssize_t>(msg.size())) << "sendto errno " << errno;
}

// The member that received `msg`, or `lost`. Fails on a different message
// or on two receivers.
u32 receiver(Group const& g, std::vector<u8> const& msg)
{
    std::vector<pollfd> fds;
    fds.reserve(g.members.size());
    for (auto const& m : g.members) {
        fds.push_back(pollfd{.fd = m.get(), .events = POLLIN, .revents = 0});
    }
    if (::poll(fds.data(), fds.size(), 1000) <= 0) {
        return lost;
    }
    u32 who = lost;
    for (u32 i = 0; i < fds.size(); ++i) {
        std::array<u8, 2048> buf{};
        ssize_t const got = ::recv(fds[i].fd, buf.data(), buf.size(), MSG_DONTWAIT);
        if (got < 0) {
            continue;
        }
        EXPECT_EQ(who, lost) << "two members received one datagram";
        EXPECT_EQ(static_cast<usize>(got), msg.size());
        EXPECT_EQ(std::memcmp(buf.data(), msg.data(), msg.size()), 0);
        who = i;
    }
    return who;
}

// A data message (feature 1 §1.2): header word, receiver_index (LE),
// then 24 bytes standing for the counter and the tag.
std::vector<u8> data_message(u32 index)
{
    std::vector<u8> m(32, 0xa5);
    m[0] = 4;
    m[1] = m[2] = m[3] = 0;
    for (u32 i = 0; i < 4; ++i) {
        m[4 + i] = static_cast<u8>(index >> (8 * i));
    }
    return m;
}

TEST(SteeringK1, DataMessagesGoToTheMemberNamedByTheIndexLowByte)
{
    for (u32 const w : {1U, 2U, 3U, 4U, 7U}) {
        Group const g = open_group({.port = static_cast<u16>(base_port + w), .members = w});
        for (int const family : {AF_INET, AF_INET6}) {
            for (u16 const src : {u16{0}, u16{50001}, u16{50002}}) {
                Client const c = client(family, src);
                for (u32 low = 0; low < 256; ++low) {
                    // The high bytes vary and must not matter.
                    u32 const high = (low * 0x9e3779b9U) & ~0xffU;
                    auto const msg = data_message(high | low);
                    send_to(c, g, msg);
                    ASSERT_EQ(receiver(g, msg), low % w)
                        << "W=" << w << " family " << family << " low byte " << low;
                }
            }
        }
    }
}

// Types 1 to 3, and a type-4 word with a reserved byte set, take the
// fallback: the program answers 0xffffffff. Every one must still arrive,
// each 4-tuple on one member, the same member the kernel's hash picks with
// no program at all, and many tuples spread over the group.
TEST(SteeringK1, OtherMessagesFallBackToTheKernelHash)
{
    Group const g = open_group({.port = base_port + 100, .members = 4});
    std::vector<std::vector<u8>> const kinds = {
        {1, 0, 0, 0, 7, 7, 7, 7}, {2, 0, 0, 0, 7}, {3, 0, 0, 0}, {4, 1, 0, 0, 5, 0, 0, 0, 0}};
    std::map<u16, u32> steered;
    std::set<u32> used;
    for (u16 src = 52000; src < 52064; ++src) {
        Client const c = client(AF_INET, src);
        u32 first = lost;
        for (auto const& msg : kinds) {
            send_to(c, g, msg);
            u32 const who = receiver(g, msg);
            ASSERT_NE(who, lost) << "fallback datagram from port " << src << " lost";
            if (first != lost) {
                EXPECT_EQ(who, first) << "one 4-tuple, two members";
            }
            first = who;
        }
        steered[src] = first;
        used.insert(first);
    }
    EXPECT_GT(used.size(), 1U) << "64 tuples all hashed to one member";

    // The same tuples with the program detached: the kernel's own choice.
    int const detach = 0;
    if (::setsockopt(g.members.at(0).get(), SOL_SOCKET, SO_DETACH_REUSEPORT_BPF, &detach,
                     sizeof detach) != 0) {
        std::cout << "[ report   ] SO_DETACH_REUSEPORT_BPF failed (errno " << errno
                  << "); hash comparison skipped\n";
        return;
    }
    usize same = 0;
    for (auto const& [src, member] : steered) {
        Client const c = client(AF_INET, src);
        send_to(c, g, kinds[0]);
        same += receiver(g, kinds[0]) == member ? 1 : 0;
    }
    EXPECT_EQ(same, steered.size()) << "the fallback is not the kernel's hash";
}

// A datagram too short for a load ends the program with 0: member 0.
TEST(SteeringK1, ShortDatagramsGoToMemberZero)
{
    Group const g = open_group({.port = base_port + 200, .members = 4});
    std::vector<std::vector<u8>> const shorts = {{}, {4}, {4, 0, 0}, {4, 0, 0, 0}};
    for (u16 src = 53000; src < 53016; ++src) {
        Client const c = client(AF_INET6, src);
        for (auto const& msg : shorts) {
            send_to(c, g, msg);
            EXPECT_EQ(receiver(g, msg), 0U) << msg.size() << "-byte datagram";
        }
    }
}

// (c) The order holds for the group's life while no member closes. What a
// close does is reported for the record (decision 0022): the engine never
// closes one member while the others run.
TEST(SteeringK1, MemberIndexIsBindOrderAndStaysFixed)
{
    constexpr u32 w = 4;
    Group g = open_group({.port = base_port + 300, .members = w});
    Client const c = client(AF_INET, 0);
    for (int round = 0; round < 3; ++round) {
        for (u32 low = 0; low < 8; ++low) {
            auto const msg = data_message(0xabcd0000U | low);
            send_to(c, g, msg);
            ASSERT_EQ(receiver(g, msg), low % w) << "round " << round;
        }
        ::usleep(100'000);
    }
    g.members.at(1).reset();
    std::string after;
    for (u32 low = 0; low < w; ++low) {
        auto const msg = data_message(low);
        send_to(c, g, msg);
        u32 const who = receiver(g, msg);
        after += " " + std::to_string(low) + "->" + (who == lost ? "lost" : std::to_string(who));
    }
    std::cout << "[ report   ] after closing member 1 of 4, low byte -> member:" << after << '\n';
}

} // namespace
} // namespace styx::netns_engine
