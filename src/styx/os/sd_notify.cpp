#include "styx/os/sd_notify.hpp"
#include "styx/os/inject.hpp"

#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>

#include <cerrno>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <string_view>

namespace styx::os {

std::string_view notify_socket_from_env() noexcept
{
    // NOLINTNEXTLINE(concurrency-mt-unsafe): read on the control thread only, never set
    char const* const s = std::getenv("NOTIFY_SOCKET");
    return s != nullptr ? std::string_view(s) : std::string_view();
}

std::expected<void, Error> sd_notify(std::string_view socket, std::string_view message) noexcept
{
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    // An abstract name keeps no terminating NUL; a path needs room for one.
    bool const abstract = socket.starts_with('@');
    if (socket.empty() || socket.size() + (abstract ? 0U : 1U) > sizeof addr.sun_path) {
        return std::unexpected(Error{.call = "sd_notify", .code = ENAMETOOLONG});
    }
    std::memcpy(&addr.sun_path[0], socket.data(), socket.size());
    if (abstract) {
        addr.sun_path[0] = '\0';
    }
    auto const len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + socket.size());

    Fd const fd(injected("socket") ? -1 : ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0));
    if (!fd.valid()) {
        return std::unexpected(Error{.call = "socket", .code = errno});
    }
    // sockaddr_un is passed as the generic sockaddr the API takes.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    auto const* const sa = reinterpret_cast<sockaddr const*>(&addr);
    for (;;) {
        ssize_t const n = injected("sendto") ? -1
                                             : ::sendto(fd.get(), message.data(), message.size(),
                                                        MSG_NOSIGNAL, sa, len);
        if (n >= 0) {
            return {};
        }
        if (errno != EINTR) {
            return std::unexpected(Error{.call = "sendto", .code = errno});
        }
    }
}

} // namespace styx::os
