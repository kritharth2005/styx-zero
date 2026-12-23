#include "styx/os/rtnl.hpp"

#include "styx/core/types.hpp"
#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/socket.h>
#include <sys/types.h>

#include <array>
#include <cerrno>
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

} // namespace styx::os
