// styx_netns_capture: records the WireGuard datagrams on one interface, for
// the §10.1 cross-check of a real kernel WireGuard transcript against the
// Python reference implementation (feature 1 M5, decision 0016). Test code
// only; an observer on the wire, not part of the peer.
//
//   styx_netns_capture --dev IFACE --port PORT --seconds S
//
// Prints one line per IPv4 UDP datagram to or from PORT seen on IFACE:
// "out <hex>" for datagrams this host sent, "in <hex>" for datagrams it
// received. The hex is the UDP payload: handshake messages and encrypted data
// packets, as on the wire. Exits after S seconds or on SIGTERM.

#include "styx/core/types.hpp"

#include "netns_util.hpp"

#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <signal.h> // NOLINT(modernize-deprecated-headers): sigaction is POSIX
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/types.h>

#include <array>
#include <csignal>
#include <cstdio>
#include <exception>
#include <format>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

namespace styx::netns {
namespace {

constexpr usize eth_header = 14;
constexpr usize udp_header = 8;
constexpr u8 ipproto_udp = 17;

// Set by the signal handler, which can reach nothing but globals.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
std::sig_atomic_t volatile g_stop = 0;

extern "C" void on_signal(int /*sig*/)
{
    g_stop = 1;
}

u16 be16(std::span<u8 const> b, usize off)
{
    return static_cast<u16>((b[off] << 8U) | b[off + 1]);
}

std::string hex(std::span<u8 const> b)
{
    std::string s;
    s.reserve(b.size() * 2);
    for (u8 const x : b) {
        s += std::format("{:02x}", x);
    }
    return s;
}

// The UDP payload of an Ethernet frame carrying IPv4/UDP to or from `port`;
// empty if the frame is anything else.
std::span<u8 const> udp_payload(std::span<u8 const> frame, u16 port)
{
    if (frame.size() < eth_header + 20 + udp_header || be16(frame, 12) != ETH_P_IP) {
        return {};
    }
    auto const ip = frame.subspan(eth_header);
    usize const ihl = static_cast<usize>(ip[0] & 0x0FU) * 4;
    if ((ip[0] >> 4U) != 4 || ihl < 20 || ip[9] != ipproto_udp || ip.size() < ihl + udp_header) {
        return {};
    }
    auto const udp = ip.subspan(ihl);
    if (be16(udp, 0) != port && be16(udp, 2) != port) {
        return {};
    }
    usize const len = be16(udp, 4);
    if (len < udp_header || len > udp.size()) {
        return {};
    }
    return udp.subspan(udp_header, len - udp_header);
}

int run(int argc, char** argv)
{
    std::span<char*> const args(argv, static_cast<usize>(argc));
    std::string dev;
    u16 port = 0;
    double seconds = 10;
    for (usize i = 1; i + 1 < args.size(); i += 2) {
        std::string_view const k = args[i];
        std::string const v = args[i + 1];
        if (k == "--dev") {
            dev = v;
        } else if (k == "--port") {
            port = static_cast<u16>(std::stoul(v));
        } else if (k == "--seconds") {
            seconds = std::stod(v);
        } else {
            throw std::runtime_error("unknown option " + std::string(k));
        }
    }
    if (dev.empty() || port == 0) {
        throw std::runtime_error("usage: styx_netns_capture --dev IFACE --port PORT --seconds S");
    }
    Fd const fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (fd < 0) {
        throw_errno("AF_PACKET socket");
    }
    sockaddr_ll ll{};
    ll.sll_family = AF_PACKET;
    ll.sll_protocol = htons(ETH_P_ALL);
    ll.sll_ifindex = static_cast<int>(if_nametoindex(dev.c_str()));
    if (ll.sll_ifindex == 0) {
        throw_errno("if_nametoindex " + dev);
    }
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): the socket API's contract
    if (bind(fd, reinterpret_cast<sockaddr const*>(&ll), sizeof ll) != 0) {
        throw_errno("bind " + dev);
    }
    say("capturing");

    i64 const deadline = now_ns() + static_cast<i64>(seconds * 1e9);
    std::array<u8, 65536> buf{};
    while (g_stop == 0 && now_ns() < deadline) {
        pollfd p{.fd = fd, .events = POLLIN, .revents = 0};
        if (poll(&p, 1, 100) <= 0) {
            continue;
        }
        sockaddr_ll from{};
        socklen_t len = sizeof from;
        // The socket API's contract: a sockaddr_ll passed as sockaddr.
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        auto* const from_addr = reinterpret_cast<sockaddr*>(&from);
        ssize_t const n = recvfrom(fd, buf.data(), buf.size(), MSG_DONTWAIT, from_addr, &len);
        if (n <= 0) {
            continue;
        }
        auto const payload = udp_payload(std::span{buf}.first(static_cast<usize>(n)), port);
        if (payload.empty()) {
            continue;
        }
        say(std::format("{} {}", from.sll_pkttype == PACKET_OUTGOING ? "out" : "in", hex(payload)));
    }
    return 0;
}

} // namespace
} // namespace styx::netns

int main(int argc, char** argv)
{
    try {
        struct sigaction sa{};
        sa.sa_handler = styx::netns::on_signal;
        (void)sigaction(SIGTERM, &sa, nullptr);
        (void)sigaction(SIGINT, &sa, nullptr);
        return styx::netns::run(argc, argv);
    } catch (std::exception const& e) {
        (void)std::fputs((std::string("styx_netns_capture: ") + e.what() + "\n").c_str(), stderr);
        return 2;
    }
}
