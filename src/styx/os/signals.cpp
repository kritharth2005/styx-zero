#include "styx/os/signals.hpp"
#include "styx/os/inject.hpp"

#include "styx/core/assert.hpp"
#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <signal.h> // NOLINT(modernize-deprecated-headers): sigaction, pthread_sigmask are POSIX
#include <sys/signalfd.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <expected>
#include <initializer_list>

namespace styx::os {

std::expected<void, Error> block_all_signals() noexcept
{
    sigset_t all; // NOLINT(misc-include-cleaner): glibc maps it to a bits/ header
    ::sigfillset(&all);
    // pthread_sigmask returns the error number instead of setting errno.
    int const rc = injected("pthread_sigmask") ? EIO : ::pthread_sigmask(SIG_BLOCK, &all, nullptr);
    if (rc != 0) {
        return std::unexpected(Error{.call = "pthread_sigmask", .code = rc});
    }
    return {};
}

std::expected<void, Error> ignore_sigpipe() noexcept
{
    struct sigaction sa{};
    sa.sa_handler = SIG_IGN; // NOLINT(cppcoreguidelines-pro-type-union-access): POSIX API
    ::sigemptyset(&sa.sa_mask);
    if (injected("sigaction") || ::sigaction(SIGPIPE, &sa, nullptr) != 0) {
        return std::unexpected(Error{.call = "sigaction", .code = errno});
    }
    return {};
}

std::expected<SignalFd, Error> SignalFd::create(std::initializer_list<int> signals) noexcept
{
    sigset_t set; // NOLINT(misc-include-cleaner): glibc maps it to a bits/ header
    ::sigemptyset(&set);
    for (int const s : signals) {
        if (::sigaddset(&set, s) != 0) {
            return std::unexpected(Error{.call = "sigaddset", .code = errno});
        }
    }
    int const fd = injected("signalfd") ? -1 : ::signalfd(-1, &set, SFD_CLOEXEC);
    if (fd < 0) {
        return std::unexpected(Error{.call = "signalfd", .code = errno});
    }
    return SignalFd(Fd(fd));
}

std::expected<int, Error> SignalFd::wait() const noexcept
{
    signalfd_siginfo info{};
    for (;;) {
        ssize_t const n = ::read(fd_.get(), &info, sizeof info);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return std::unexpected(Error{.call = "read signalfd", .code = errno});
        }
        // The kernel returns whole signalfd_siginfo records only.
        STYX_ASSERT(static_cast<unsigned long>(n) == sizeof info);
        return static_cast<int>(info.ssi_signo);
    }
}

} // namespace styx::os
