#include "styx/os/flock.hpp"
#include "styx/os/inject.hpp"

#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>

#include <cerrno>
#include <expected>

namespace styx::os {
namespace {

// Only root (the engine) reads or writes the runtime directory and the lock.
constexpr mode_t private_dir_mode = 0700;
constexpr mode_t private_file_mode = 0600;

} // namespace

std::expected<void, Error> ensure_directory(char const* dir) noexcept
{
    if ((injected("mkdir") || ::mkdir(dir, private_dir_mode) != 0) && errno != EEXIST) {
        return std::unexpected(Error{.call = "mkdir", .code = errno});
    }
    return {};
}

std::expected<Fd, Error> lock_exclusive(char const* path) noexcept
{
    // open(2) is variadic for its mode argument.
    // NOLINTBEGIN(cppcoreguidelines-pro-type-vararg)
    Fd fd(injected("open")
              ? -1
              : ::open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, private_file_mode));
    // NOLINTEND(cppcoreguidelines-pro-type-vararg)
    if (!fd.valid()) {
        return std::unexpected(Error{.call = "open", .code = errno});
    }
    while (injected("flock") || ::flock(fd.get(), LOCK_EX | LOCK_NB) != 0) {
        if (errno != EINTR) {
            return std::unexpected(Error{.call = "flock", .code = errno});
        }
    }
    return fd;
}

} // namespace styx::os
