#include "styx/os/timerfd.hpp"
#include "styx/os/inject.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <sys/timerfd.h>
#include <time.h> // NOLINT(modernize-deprecated-headers): itimerspec
#include <unistd.h>

#include <cerrno>
#include <expected>

namespace styx::os {

namespace {

void settime(int fd, MonoTime at) noexcept
{
    i64 const at_ns = at.ns;
    STYX_ASSERT(at_ns >= 0);
    // <time.h> declares itimerspec; tidy maps it to a glibc-internal header.
    itimerspec spec{}; // NOLINT(misc-include-cleaner)
    spec.it_value.tv_sec = static_cast<decltype(spec.it_value.tv_sec)>(at_ns / ns_per_s);
    spec.it_value.tv_nsec = static_cast<decltype(spec.it_value.tv_nsec)>(at_ns % ns_per_s);
    int const rc = ::timerfd_settime(fd, TFD_TIMER_ABSTIME, &spec, nullptr);
    STYX_ASSERT(rc == 0);
}

} // namespace

std::expected<TimerFd, Error> TimerFd::create() noexcept
{
    // Tidy attributes CLOCK_BOOTTIME to <linux/time.h>, which clashes with
    // <time.h>; <sys/timerfd.h> provides it here.
    // NOLINTBEGIN(misc-include-cleaner)
    int const fd = injected("timerfd_create")
                       ? -1
                       : ::timerfd_create(CLOCK_BOOTTIME, TFD_NONBLOCK | TFD_CLOEXEC);
    // NOLINTEND(misc-include-cleaner)
    if (fd < 0) {
        return std::unexpected(Error{.call = "timerfd_create", .code = errno});
    }
    return TimerFd(Fd(fd));
}

void TimerFd::arm_at(MonoTime at) const noexcept
{
    // An all-zero it_value disarms, so time 0 is armed as 1 ns: both are
    // long past.
    settime(fd_.get(), at.ns == 0 ? MonoTime{1} : at);
}

void TimerFd::disarm() const noexcept
{
    itimerspec const spec{}; // NOLINT(misc-include-cleaner): as in settime
    int const rc = ::timerfd_settime(fd_.get(), TFD_TIMER_ABSTIME, &spec, nullptr);
    STYX_ASSERT(rc == 0);
}

u64 TimerFd::drain() const noexcept
{
    u64 count = 0;
    for (;;) {
        ssize_t const n = ::read(fd_.get(), &count, sizeof count);
        if (n == static_cast<ssize_t>(sizeof count)) {
            return count;
        }
        STYX_ASSERT(n < 0);
        if (errno == EAGAIN) {
            return 0;
        }
        STYX_ASSERT(errno == EINTR);
    }
}

} // namespace styx::os
