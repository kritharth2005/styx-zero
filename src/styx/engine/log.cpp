#include "styx/engine/log.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/os/clock.hpp"
#include "styx/os/error.hpp"
#include "styx/os/io.hpp"

#include <unistd.h>

#include <algorithm>
#include <array>
#include <charconv>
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

Num::Num(u64 v) noexcept
{
    auto const r = std::to_chars(buf_.data(), buf_.data() + buf_.size(), v);
    len_ = static_cast<usize>(r.ptr - buf_.data());
}

void log_event(std::string_view what, std::initializer_list<std::string_view> detail) noexcept
{
    // t=<seconds>.<microseconds>
    i64 const ns = os::monotonic_now().ns;
    Num const sec(static_cast<u64>(ns / ns_per_s));
    constexpr i64 ns_per_us = 1000;
    constexpr u64 decimal = 10;
    constexpr usize digits = 6;
    std::array<char, digits + 2> frac{'.', '0', '0', '0', '0', '0', '0', ' '};
    u64 us = static_cast<u64>((ns % ns_per_s) / ns_per_us);
    for (usize i = digits; i >= 1; --i) {
        frac.at(i) = static_cast<char>('0' + (us % decimal));
        us /= decimal;
    }
    std::array<char, 512> buf{};
    usize n = 0;
    auto append = [&](std::string_view s) {
        usize const room = buf.size() - 1 - n;
        usize const k = std::min(s.size(), room);
        std::ranges::copy(s.substr(0, k), buf.begin() + static_cast<std::ptrdiff_t>(n));
        n += k;
    };
    append("styx-engine: t=");
    append(sec);
    append(std::string_view(frac.data(), frac.size()));
    append(what);
    if (detail.size() > 0) {
        append(" ");
    }
    for (std::string_view const p : detail) {
        append(p);
    }
    log({std::string_view(buf.data(), n).substr(std::string_view("styx-engine: ").size())});
}

void log_error(std::string_view step, os::Error const& e) noexcept
{
    log({step, ": ", e.call, ": ", os::describe(e)});
}

} // namespace styx::engine
