#include "styx/os/file.hpp"
#include "styx/os/inject.hpp"

#include "styx/core/types.hpp"
#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#include <expected>
#include <vector>

namespace styx::os {

std::expected<FileContents, Error> read_file(char const* path, usize max_bytes) noexcept
{
    // O_NOFOLLOW is not used: /etc/styx/engine.conf may be a link that an
    // administrator manages; the check applies to the file it reaches.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): open(2) has an optional mode
    Fd const fd(injected("open") ? -1 : ::open(path, O_RDONLY | O_CLOEXEC | O_NOCTTY));
    if (!fd.valid()) {
        return std::unexpected(Error{.call = "open", .code = errno});
    }
    struct stat st{};
    if (injected("fstat") || ::fstat(fd.get(), &st) != 0) {
        return std::unexpected(Error{.call = "fstat", .code = errno});
    }
    if (!S_ISREG(st.st_mode)) {
        return std::unexpected(Error{.call = "open", .code = EINVAL});
    }
    if (st.st_size < 0 || static_cast<usize>(st.st_size) > max_bytes) {
        return std::unexpected(Error{.call = "read", .code = EFBIG});
    }
    FileContents out;
    out.owner = st.st_uid;
    constexpr mode_t permission_bits = 07777; // rwx for owner, group, others; suid, sgid, sticky
    out.mode = st.st_mode & permission_bits;
    // One byte more than the limit, to notice a file that grew.
    out.buffer.resize(max_bytes + 1);
    usize used = 0;
    while (used < out.buffer.size()) {
        ssize_t const n = ::read(fd.get(), &out.buffer[used], out.buffer.size() - used);
        if (n == 0) {
            break;
        }
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return std::unexpected(Error{.call = "read", .code = errno});
        }
        used += static_cast<usize>(n);
    }
    if (used > max_bytes) {
        return std::unexpected(Error{.call = "read", .code = EFBIG});
    }
    out.size = used;
    return out;
}

} // namespace styx::os
