#include "styx/os/eventfd.hpp"
#include "styx/os/inject.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"
#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <sys/eventfd.h>
#include <unistd.h>

#include <cerrno>
#include <expected>

namespace styx::os {

std::expected<EventFd, Error> EventFd::create() noexcept
{
    int const fd = injected("eventfd") ? -1 : ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (fd < 0) {
        return std::unexpected(Error{.call = "eventfd", .code = errno});
    }
    return EventFd(Fd(fd));
}

void EventFd::signal() const noexcept
{
    u64 const one = 1;
    for (;;) {
        ssize_t const n = ::write(fd_.get(), &one, sizeof one);
        if (n == static_cast<ssize_t>(sizeof one)) {
            return;
        }
        STYX_ASSERT(n < 0);
        STYX_ASSERT(errno == EINTR);
    }
}

bool EventFd::drain() const noexcept
{
    u64 count = 0;
    for (;;) {
        ssize_t const n = ::read(fd_.get(), &count, sizeof count);
        if (n == static_cast<ssize_t>(sizeof count)) {
            return true;
        }
        STYX_ASSERT(n < 0);
        if (errno == EAGAIN) {
            return false;
        }
        STYX_ASSERT(errno == EINTR);
    }
}

} // namespace styx::os
