#include "styx/os/thread.hpp"

#include "styx/os/error.hpp"

#include <pthread.h>

#include <expected>

namespace styx::os {

std::expected<void, Error> set_thread_name(char const* name) noexcept
{
    // Returns the error number instead of setting errno.
    int const rc = ::pthread_setname_np(::pthread_self(), name);
    if (rc != 0) {
        return std::unexpected(Error{.call = "pthread_setname_np", .code = rc});
    }
    return {};
}

} // namespace styx::os
