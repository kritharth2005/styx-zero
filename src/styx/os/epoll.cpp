#include "styx/os/epoll.hpp"
#include "styx/os/inject.hpp"

#include "styx/core/types.hpp"
#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <sys/epoll.h>

#include <cerrno>
#include <expected>
#include <span>

namespace styx::os {
namespace {

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): epoll_ctl's own order
std::expected<void, Error> control(int epfd, int op, int fd, u32 events, u64 tag,
                                   char const* call) noexcept
{
    epoll_event ev{};
    ev.events = events;
    ev.data.u64 = tag; // NOLINT(cppcoreguidelines-pro-type-union-access): the epoll API
    if (::epoll_ctl(epfd, op, fd, &ev) != 0) {
        return std::unexpected(Error{.call = call, .code = errno});
    }
    return {};
}

} // namespace

std::expected<Epoll, Error> Epoll::create() noexcept
{
    int const fd = injected("epoll_create1") ? -1 : ::epoll_create1(EPOLL_CLOEXEC);
    if (fd < 0) {
        return std::unexpected(Error{.call = "epoll_create1", .code = errno});
    }
    return Epoll(Fd(fd));
}

std::expected<void, Error> Epoll::add(int fd, u32 events, u64 tag) const noexcept
{
    if (injected("epoll_ctl ADD")) {
        return std::unexpected(Error{.call = "epoll_ctl ADD", .code = errno});
    }
    return control(fd_.get(), EPOLL_CTL_ADD, fd, events, tag, "epoll_ctl ADD");
}

std::expected<void, Error> Epoll::modify(int fd, u32 events, u64 tag) const noexcept
{
    return control(fd_.get(), EPOLL_CTL_MOD, fd, events, tag, "epoll_ctl MOD");
}

std::expected<void, Error> Epoll::remove(int fd) const noexcept
{
    return control(fd_.get(), EPOLL_CTL_DEL, fd, 0, 0, "epoll_ctl DEL");
}

std::expected<usize, Error> Epoll::wait(std::span<epoll_event> out, int timeout_ms) const noexcept
{
    int const n = ::epoll_wait(fd_.get(), out.data(), static_cast<int>(out.size()), timeout_ms);
    if (n >= 0) {
        return static_cast<usize>(n);
    }
    if (errno == EINTR) {
        return 0;
    }
    return std::unexpected(Error{.call = "epoll_wait", .code = errno});
}

} // namespace styx::os
