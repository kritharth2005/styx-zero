#include "styx/os/io.hpp"

#include "styx/core/types.hpp"
#include "styx/os/error.hpp"

#include <unistd.h>

#include <cerrno>
#include <expected>
#include <span>

namespace styx::os {

std::expected<void, Error> write_all(int fd, std::span<char const> bytes) noexcept
{
    while (!bytes.empty()) {
        ssize_t const n = ::write(fd, bytes.data(), bytes.size());
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return std::unexpected(Error{.call = "write", .code = errno});
        }
        bytes = bytes.subspan(static_cast<usize>(n));
    }
    return {};
}

} // namespace styx::os
