#include "styx/os/flock.hpp"

#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>

#include <cerrno>
#include <expected>

namespace styx::os {

std::expected<void, Error> ensure_directory(char const* dir) noexcept
{
    if (::mkdir(dir, 0700) != 0 && errno != EEXIST) {
        return std::unexpected(Error{"mkdir", errno});
    }
    return {};
}

std::expected<Fd, Error> lock_exclusive(char const* path) noexcept
{
    // open(2) is variadic for its mode argument.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg)
    Fd fd(::open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (!fd.valid()) {
        return std::unexpected(Error{"open", errno});
    }
    while (::flock(fd.get(), LOCK_EX | LOCK_NB) != 0) {
        if (errno != EINTR) {
            return std::unexpected(Error{"flock", errno});
        }
    }
    return fd;
}

} // namespace styx::os
