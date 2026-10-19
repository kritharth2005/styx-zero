#include "styx/core/assert.hpp"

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
    // snprintf, not std::format: it formats into the fixed buffer without
    // allocating, which matters if the assert fired inside the allocator.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg)
    int const n = std::snprintf(buf.data(), buf.size(), "STYX_ASSERT failed: %s (%s:%d, %s)\n",
                                expr, file, line, func);
    if (n > 0) {
        std::size_t const len =
            static_cast<std::size_t>(n) < buf.size() ? static_cast<std::size_t>(n) : buf.size() - 1;
        // Best effort: nothing useful can be done if stderr is gone.
        [[maybe_unused]] ssize_t const written = ::write(STDERR_FILENO, buf.data(), len);
    }
    std::abort();
}

} // namespace styx::core::detail
