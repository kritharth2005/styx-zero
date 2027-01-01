#include "styx/os/rtnl.hpp"

#include "styx/core/types.hpp"
#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <expected>
#include <span>
#include <string_view>

namespace styx::os {

std::expected<Fd, Error> open_rtnl() noexcept
{
    Fd fd(::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE));
    if (!fd.valid()) {
        return std::unexpected(Error{.call = "socket(AF_NETLINK)", .code = errno});
    }
    return fd;
}

u32 interface_index(std::string_view name) noexcept
{
    std::array<char, IF_NAMESIZE> n{};
    if (name.size() >= n.size()) {
        return 0;
    }
    name.copy(n.data(), name.size());
    return ::if_nametoindex(n.data());
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): a socket and an interface index
std::expected<std::span<u8 const>, Error> get_link(int fd, u32 ifindex, std::span<u8> buf) noexcept
{
    struct Request {
        nlmsghdr h;
        ifinfomsg i;
    } req{};
    req.h.nlmsg_len = sizeof req;
    req.h.nlmsg_type = RTM_GETLINK;
    req.h.nlmsg_flags = NLM_F_REQUEST;
    req.i.ifi_family = AF_UNSPEC;
    req.i.ifi_index = static_cast<int>(ifindex);
    if (::send(fd, &req, sizeof req, MSG_DONTWAIT) != static_cast<ssize_t>(sizeof req)) {
        return std::unexpected(Error{.call = "send(RTM_GETLINK)", .code = errno});
    }
    ssize_t const n = ::recv(fd, buf.data(), buf.size(), MSG_DONTWAIT | MSG_TRUNC);
    if (n < 0) {
        return std::unexpected(Error{.call = "recv(RTM_NEWLINK)", .code = errno});
    }
    if (static_cast<usize>(n) > buf.size()) {
        return std::unexpected(Error{.call = "recv(RTM_NEWLINK)", .code = EMSGSIZE});
    }
    return std::span<u8 const>(buf.first(static_cast<usize>(n)));
}

namespace {

std::expected<std::span<u8 const>, Error> receive(int fd, std::span<u8> buf,
                                                  char const* call) noexcept
{
    ssize_t const n = ::recv(fd, buf.data(), buf.size(), MSG_DONTWAIT | MSG_TRUNC);
    if (n < 0) {
        return std::unexpected(Error{.call = call, .code = errno});
    }
    if (static_cast<usize>(n) > buf.size()) {
        return std::unexpected(Error{.call = call, .code = EMSGSIZE});
    }
    return std::span<u8 const>(buf.first(static_cast<usize>(n)));
}

} // namespace

std::expected<std::span<u8 const>, Error> get_route(int fd, in6_addr const& dst, u32 mark,
                                                    std::span<u8> buf) noexcept
{
    constexpr usize v4_mapped_at = 12; // ::ffff:a.b.c.d
    struct Attr {
        rtattr a;
        std::array<u8, 16> v;
    };
    struct Mark {
        rtattr a;
        u32 v;
    };
    // RTA_MARK first, at a fixed place; mark 0 is the unmarked lookup.
    struct Request {
        nlmsghdr h;
        rtmsg r;
        Mark mark;
        Attr dst;
    } req{};
    bool const v4 = IN6_IS_ADDR_V4MAPPED(&dst);
    usize const alen = v4 ? 4 : 16;
    req.h.nlmsg_type = RTM_GETROUTE;
    req.h.nlmsg_flags = NLM_F_REQUEST;
    req.r.rtm_family = v4 ? AF_INET : AF_INET6;
    req.r.rtm_dst_len = static_cast<u8>(alen * 8);
    req.r.rtm_flags = RTM_F_FIB_MATCH;
    req.mark.a.rta_type = RTA_MARK;
    req.mark.a.rta_len = static_cast<u16>(sizeof req.mark);
    req.mark.v = mark;
    req.dst.a.rta_type = RTA_DST;
    req.dst.a.rta_len = static_cast<u16>(sizeof(rtattr) + alen);
    std::memcpy(req.dst.v.data(), v4 ? &dst.s6_addr[v4_mapped_at] : dst.s6_addr, alen);
    usize const len = offsetof(Request, dst) + RTA_ALIGN(req.dst.a.rta_len);
    req.h.nlmsg_len = static_cast<u32>(len);
    if (::send(fd, &req, len, MSG_DONTWAIT) != static_cast<ssize_t>(len)) {
        return std::unexpected(Error{.call = "send(RTM_GETROUTE)", .code = errno});
    }
    return receive(fd, buf, "recv(RTM_NEWROUTE)");
}

} // namespace styx::os
