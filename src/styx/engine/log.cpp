#include "styx/engine/log.hpp"

#include "styx/core/types.hpp"
#include "styx/os/error.hpp"
#include "styx/os/io.hpp"

#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <initializer_list>
#include <span>
#include <string_view>

namespace styx::engine {

void log(std::initializer_list<std::string_view> parts) noexcept
{
    std::array<char, 512> buf{};
    usize n = 0;
    auto append = [&](std::string_view s) {
        usize const room = buf.size() - 1 - n; // keep one byte for '\n'
        usize const k = std::min(s.size(), room);
        std::ranges::copy(s.substr(0, k), buf.begin() + static_cast<std::ptrdiff_t>(n));
        n += k;
    };
    append("styx-engine: ");
    for (std::string_view const p : parts) {
        append(p);
    }
    buf.at(n++) = '\n';
    // Best effort: if stderr is gone there is nowhere to report it.
    [[maybe_unused]] auto const r = os::write_all(STDERR_FILENO, std::span(buf.data(), n));
}

void log_error(std::string_view step, os::Error const& e) noexcept
{
    log({step, ": ", e.call, ": ", os::describe(e)});
}

} // namespace styx::engine
