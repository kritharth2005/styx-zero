#include "styx/core/assert.hpp"

#include <unistd.h>

#include <cstdio>
#include <cstdlib>

namespace styx::core::detail {

void assert_fail(char const* expr, char const* file, int line, char const* func) noexcept
{
    // Format into a stack buffer and emit with one write(2): no allocation
    // and no stdio lock, so this works even if the failing thread holds the
    // allocator or stderr lock. Truncation is acceptable.
    char buf[1024];
    int const n = std::snprintf(buf, sizeof buf, "STYX_ASSERT failed: %s (%s:%d, %s)\n", expr,
                                file, line, func);
    if (n > 0) {
        auto const len = static_cast<std::size_t>(n) < sizeof buf ? static_cast<std::size_t>(n)
                                                                  : sizeof buf - 1;
        // Best effort: nothing useful can be done if stderr is gone.
        [[maybe_unused]] ssize_t const written = ::write(STDERR_FILENO, buf, len);
    }
    std::abort();
}

} // namespace styx::core::detail
