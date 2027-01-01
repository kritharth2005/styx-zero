#include "styx/os/udp.hpp"
#include "styx/os/inject.hpp"

#include "styx/core/types.hpp"
#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <linux/sock_diag.h> // SK_MEMINFO_*
#include <netinet/in.h>
#include <netinet/udp.h>
#include <sys/socket.h>
#include <sys/types.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <expected>
#include <limits>
#include <span>

namespace styx::os {
namespace {

std::expected<void, Error> set_int(int fd, int level, int name, int value, char const* call)
{
    if (injected(call) || ::setsockopt(fd, level, name, &value, sizeof value) != 0) {
        return std::unexpected(Error{.call = call, .code = errno});
    }
    return {};
}

// A forced buffer size; without CAP_NET_ADMIN, the capped one.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): named at its two calls
std::expected<void, Error> set_buffer(int fd, int forced, int plain, int bytes)
{
    char const* const call = "setsockopt SO_RCVBUFFORCE/SO_SNDBUFFORCE";
    if (!injected(call) && ::setsockopt(fd, SOL_SOCKET, forced, &bytes, sizeof bytes) == 0) {
        return {};
    }
    if (errno != EPERM) { // an injected fault sets EIO
        return std::unexpected(Error{.call = call, .code = errno});
    }
    return set_int(fd, SOL_SOCKET, plain, bytes, "setsockopt SO_RCVBUF/SO_SNDBUF");
}

int get_int(int fd, int name) noexcept
{
    int v = 0;
    socklen_t len = sizeof v;
    return ::getsockopt(fd, SOL_SOCKET, name, &v, &len) == 0 ? v : -1;
}

} // namespace

std::expected<SocketBuffers, Error> socket_buffers(int fd) noexcept
{
    int const recv = get_int(fd, SO_RCVBUF);
    int const send = get_int(fd, SO_SNDBUF);
    if (recv < 0 || send < 0) {
        return std::unexpected(Error{.call = "getsockopt SO_RCVBUF/SO_SNDBUF", .code = errno});
    }
    return SocketBuffers{.recv = static_cast<u32>(recv), .send = static_cast<u32>(send)};
}

#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103 // NOLINT(cppcoreguidelines-macro-usage): linux/udp.h's value
#endif
#ifndef UDP_GRO
#define UDP_GRO 104 // NOLINT(cppcoreguidelines-macro-usage): linux/udp.h's value
#endif

static_assert(CMSG_SPACE(sizeof(u16)) <= gso_cmsg_space);

bool udp_gso_supported(int fd) noexcept
{
    int const zero = 0;
    return !injected("setsockopt UDP_SEGMENT") &&
           ::setsockopt(fd, SOL_UDP, UDP_SEGMENT, &zero, sizeof zero) == 0;
}

void set_udp_segment(msghdr& h, std::span<u8, gso_cmsg_space> room, u16 segment_size) noexcept
{
    std::ranges::fill(room, u8{0});
    h.msg_control = room.data();
    h.msg_controllen = CMSG_SPACE(sizeof segment_size);
    cmsghdr* const c = CMSG_FIRSTHDR(&h);
    c->cmsg_level = SOL_UDP;
    c->cmsg_type = UDP_SEGMENT;
    c->cmsg_len = CMSG_LEN(sizeof segment_size);
    std::memcpy(CMSG_DATA(c), &segment_size, sizeof segment_size);
}

void clear_control(msghdr& h) noexcept
{
    h.msg_control = nullptr;
    h.msg_controllen = 0;
}

static_assert(CMSG_SPACE(sizeof(int)) <= gro_cmsg_space);

bool set_udp_gro(int fd, bool on) noexcept
{
    int const v = on ? 1 : 0;
    return !injected("setsockopt UDP_GRO") && ::setsockopt(fd, SOL_UDP, UDP_GRO, &v, sizeof v) == 0;
}

u16 gro_segment_size(msghdr const& received) noexcept
{
    // CMSG_NXTHDR takes non-const pointers; a copy of the header points at
    // the same control bytes and is only read through.
    msghdr h = received;
    // NOLINTBEGIN(*-pointer-arithmetic,*-reinterpret-cast,*-cstyle-cast): the cmsg macros
    for (cmsghdr* c = CMSG_FIRSTHDR(&h); c != nullptr; c = CMSG_NXTHDR(&h, c)) {
        if (c->cmsg_level == SOL_UDP && c->cmsg_type == UDP_GRO &&
            c->cmsg_len >= CMSG_LEN(sizeof(int))) {
            int size = 0;
            std::memcpy(&size, CMSG_DATA(c), sizeof size);
            return size > 0 && size <= std::numeric_limits<u16>::max() ? static_cast<u16>(size)
                                                                       : u16{0};
        }
    }
    // NOLINTEND(*-pointer-arithmetic,*-reinterpret-cast,*-cstyle-cast)
    return 0;
}

std::expected<Fd, Error> open_udp_reuseport(UdpOptions const& opts) noexcept
{
    Fd fd(injected("socket") ? -1
                             : ::socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (!fd.valid()) {
        return std::unexpected(Error{.call = "socket", .code = errno});
    }
    if (auto r = set_int(fd.get(), IPPROTO_IPV6, IPV6_V6ONLY, 0, "setsockopt IPV6_V6ONLY"); !r) {
        return std::unexpected(r.error());
    }
    if (auto r = set_int(fd.get(), SOL_SOCKET, SO_REUSEPORT, 1, "setsockopt SO_REUSEPORT"); !r) {
        return std::unexpected(r.error());
    }
    // Feature 6 §3: IPv4 DF clear, ICMP-learned MTUs ignored; IPv6 still uses them.
    if (auto r = set_int(fd.get(), IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_OMIT,
                         "setsockopt IP_MTU_DISCOVER");
        !r) {
        return std::unexpected(r.error());
    }
    if (auto r = set_int(fd.get(), IPPROTO_IPV6, IPV6_MTU_DISCOVER, IPV6_PMTUDISC_DONT,
                         "setsockopt IPV6_MTU_DISCOVER");
        !r) {
        return std::unexpected(r.error());
    }
    if (opts.recv_buffer > 0) {
        if (auto r = set_buffer(fd.get(), SO_RCVBUFFORCE, SO_RCVBUF, opts.recv_buffer); !r) {
            return std::unexpected(r.error());
        }
    }
    if (opts.send_buffer > 0) {
        if (auto r = set_buffer(fd.get(), SO_SNDBUFFORCE, SO_SNDBUF, opts.send_buffer); !r) {
            return std::unexpected(r.error());
        }
    }
    if (opts.fwmark != 0) {
        if (auto r = set_int(fd.get(), SOL_SOCKET, SO_MARK, static_cast<int>(opts.fwmark),
                             "setsockopt SO_MARK");
            !r) {
            return std::unexpected(r.error());
        }
    }
    sockaddr_in6 a{};
    a.sin6_family = AF_INET6;
    a.sin6_port = htons(opts.port);
    a.sin6_addr = in6addr_any;
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): the sockets API
    auto const* const sa = reinterpret_cast<sockaddr const*>(&a);
    if (injected("bind") || ::bind(fd.get(), sa, sizeof a) != 0) {
        return std::unexpected(Error{.call = "bind", .code = errno});
    }
    return fd;
}

std::expected<usize, Error> recv_batch(int fd, std::span<mmsghdr> msgs) noexcept
{
    for (;;) {
        int const n =
            ::recvmmsg(fd, msgs.data(), static_cast<unsigned>(msgs.size()), MSG_DONTWAIT, nullptr);
        if (n >= 0) {
            return static_cast<usize>(n);
        }
        if (errno == EAGAIN) {
            return 0;
        }
        if (errno != EINTR) {
            return std::unexpected(Error{.call = "recvmmsg", .code = errno});
        }
    }
}

std::expected<usize, Error> send_batch(int fd, std::span<mmsghdr> msgs) noexcept
{
    for (;;) {
        int const n = ::sendmmsg(fd, msgs.data(), static_cast<unsigned>(msgs.size()), MSG_DONTWAIT);
        if (n >= 0) {
            return static_cast<usize>(n);
        }
        if (errno == EAGAIN) {
            return 0;
        }
        if (errno != EINTR) {
            return std::unexpected(Error{.call = "sendmmsg", .code = errno});
        }
    }
}

bool send_one(int fd, std::span<u8 const> bytes, sockaddr_in6 const& to) noexcept
{
    for (;;) {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): the sockets API
        auto const* addr = reinterpret_cast<sockaddr const*>(&to);
        ssize_t const n = ::sendto(fd, bytes.data(), bytes.size(), MSG_DONTWAIT, addr, sizeof to);
        if (n >= 0) {
            return true;
        }
        if (errno != EINTR) {
            return false;
        }
    }
}

bool send_df(int fd, std::span<u8 const> bytes, sockaddr_in6 const& to) noexcept
{
    if (IN6_IS_ADDR_V4MAPPED(&to.sin6_addr)) {
        int probe = IP_PMTUDISC_PROBE;
        int omit = IP_PMTUDISC_OMIT;
        if (::setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &probe, sizeof probe) != 0) {
            return false;
        }
        bool const ok = send_one(fd, bytes, to);
        (void)::setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &omit, sizeof omit);
        return ok;
    }
    alignas(cmsghdr) std::array<u8, CMSG_SPACE(sizeof(int))> room{};
    // NOLINTNEXTLINE(misc-include-cleaner): iovec comes with <sys/socket.h>
    iovec iov{.iov_base = const_cast<u8*>(bytes.data()), // NOLINT(*-const-cast): sendmsg's API
              .iov_len = bytes.size()};
    msghdr h{};
    h.msg_name = const_cast<sockaddr_in6*>(&to); // NOLINT(*-const-cast): sendmsg's API
    h.msg_namelen = sizeof to;
    h.msg_iov = &iov;
    h.msg_iovlen = 1;
    h.msg_control = room.data();
    h.msg_controllen = room.size();
    cmsghdr* c = CMSG_FIRSTHDR(&h);
    c->cmsg_level = IPPROTO_IPV6;
    c->cmsg_type = IPV6_DONTFRAG;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    int const one = 1;
    std::memcpy(CMSG_DATA(c), &one, sizeof one);
    for (;;) {
        if (::sendmsg(fd, &h, MSG_DONTWAIT) >= 0) {
            return true;
        }
        if (errno != EINTR) {
            return false;
        }
    }
}

std::expected<u32, Error> socket_drops(int fd) noexcept
{
    std::array<u32, SK_MEMINFO_VARS> info{};
    socklen_t len = sizeof info;
    if (::getsockopt(fd, SOL_SOCKET, SO_MEMINFO, info.data(), &len) != 0) {
        return std::unexpected(Error{.call = "getsockopt SO_MEMINFO", .code = errno});
    }
    if (len < (SK_MEMINFO_DROPS + 1) * sizeof(u32)) {
        // A kernel older than the drop count (it fills only what it has).
        return std::unexpected(Error{.call = "getsockopt SO_MEMINFO", .code = EOPNOTSUPP});
    }
    return info.at(SK_MEMINFO_DROPS);
}

sockaddr_in6 mapped(sockaddr_in const& v4) noexcept
{
    // ::ffff:a.b.c.d (RFC 4291 §2.5.5.2): ten zero bytes, two 0xff, then
    // the IPv4 address.
    constexpr std::array<u8, 12> prefix = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    sockaddr_in6 a{};
    a.sin6_family = AF_INET6;
    a.sin6_port = v4.sin_port;
    std::memcpy(&a.sin6_addr, prefix.data(), prefix.size());
    std::memcpy(&a.sin6_addr.s6_addr[prefix.size()], &v4.sin_addr.s_addr, 4);
    return a;
}

} // namespace styx::os
