#include "styx/core/assert.hpp"

#include <pthread.h>
#include <unistd.h>

#include <array>
#include <cstddef>
#include <cstdio>
#include <cstdlib>

namespace styx::core::detail {

void assert_fail(char const* expr, char const* file, int line, char const* func) noexcept
{
    // Format into a stack buffer and emit with one write(2): no allocation
    // and no stdio lock, so this works even if the failing thread holds the
    // allocator or stderr lock. Truncation is acceptable.
    std::array<char, 1024> buf{};
    // The thread's name (feature 2 §8.3: abort messages name the thread),
    // e.g. "styx-w0"; 16 bytes is the kernel's limit, NUL included.
    std::array<char, 16> thread{};
    if (::pthread_getname_np(::pthread_self(), thread.data(), thread.size()) != 0) {
        thread[0] = '?';
    }
    // snprintf, not std::format: it formats into the fixed buffer without
    // allocating, which matters if the assert fired inside the allocator.
    // NOLINTBEGIN(cppcoreguidelines-pro-type-vararg)
    int const n =
        std::snprintf(buf.data(), buf.size(), "STYX_ASSERT failed: %s (%s:%d, %s) thread %s\n",
                      expr, file, line, func, thread.data());
    // NOLINTEND(cppcoreguidelines-pro-type-vararg)
    if (n > 0) {
        std::size_t const len =
            static_cast<std::size_t>(n) < buf.size() ? static_cast<std::size_t>(n) : buf.size() - 1;
        // Best effort: nothing useful can be done if stderr is gone.
        [[maybe_unused]] ssize_t const written = ::write(STDERR_FILENO, buf.data(), len);
    }
    std::abort();
}

} // namespace styx::core::detail
