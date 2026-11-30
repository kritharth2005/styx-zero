#pragma once

// Helpers shared by the netns interop tools (feature 1 M5). Test code only.

#include "styx/core/types.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <time.h> // NOLINT(modernize-deprecated-headers): clock_gettime, clock_nanosleep are POSIX
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace styx::netns {

[[noreturn]] inline void throw_errno(std::string const& what)
{
    throw std::system_error(errno, std::generic_category(), what);
}

// A file descriptor, closed on destruction.
class Fd {
public:
    // Implicit: a tool's open_*() result is stored straight into an Fd.
    Fd(int fd) noexcept // NOLINT(google-explicit-constructor)
        : fd_(fd)
    {
    }
    ~Fd()
    {
        if (fd_ >= 0) {
            (void)close(fd_);
        }
    }
    Fd(Fd const&) = delete;
    Fd& operator=(Fd const&) = delete;
    Fd(Fd&& o) noexcept
        : fd_(std::exchange(o.fd_, -1))
    {
    }
    Fd& operator=(Fd&&) = delete;

    operator int() const noexcept { return fd_; } // NOLINT(google-explicit-constructor)

private:
    int fd_;
};

// sockaddr_in as the sockaddr the socket API takes. The cast is the API's
// contract.
inline sockaddr* sockaddr_ptr(sockaddr_in& a) noexcept
{
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    return reinterpret_cast<sockaddr*>(&a);
}
inline sockaddr const* sockaddr_ptr(sockaddr_in const& a) noexcept
{
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    return reinterpret_cast<sockaddr const*>(&a);
}

inline constexpr i64 ns_per_second = 1'000'000'000;

// CLOCK_MONOTONIC in nanoseconds.
inline i64 now_ns() noexcept
{
    timespec ts{};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (static_cast<i64>(ts.tv_sec) * ns_per_second) + ts.tv_nsec;
}

// Sleeps until CLOCK_MONOTONIC reaches `t` (nanoseconds).
inline void sleep_until_ns(i64 t) noexcept
{
    timespec const ts{.tv_sec = static_cast<time_t>(t / ns_per_second),
                      .tv_nsec = static_cast<long>(t % ns_per_second)};
    (void)clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, nullptr);
}

// One line to stdout, flushed (the test script reads it as it happens).
inline void say(std::string const& line) noexcept
{
    (void)std::fputs(line.c_str(), stdout);
    (void)std::fputc('\n', stdout);
    (void)std::fflush(stdout);
}

// A receive buffer large enough for the bursts a blocked loop leaves behind.
// SO_RCVBUFFORCE (root) ignores rmem_max; SO_RCVBUF is the fallback.
inline void grow_rcvbuf(int fd, int bytes) noexcept
{
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &bytes, sizeof bytes) != 0) {
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bytes, sizeof bytes);
    }
}

// "192.0.2.2:51820".
inline sockaddr_in parse_endpoint(std::string const& text)
{
    auto const colon = text.rfind(':');
    if (colon == std::string::npos) {
        throw std::runtime_error("endpoint needs IP:PORT: " + text);
    }
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(static_cast<u16>(std::stoul(text.substr(colon + 1))));
    if (inet_pton(AF_INET, text.substr(0, colon).c_str(), &a.sin_addr) != 1) {
        throw std::runtime_error("bad IPv4 address in " + text);
    }
    return a;
}

// The value of one base64 character; -1 if it is not one.
inline int base64_sextet(char c) noexcept
{
    constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    auto const pos = alphabet.find(c);
    return pos == std::string_view::npos ? -1 : static_cast<int>(pos);
}

// A 32-byte key in standard base64, as wg(8) prints it.
inline std::array<u8, 32> decode_key(std::string_view b64)
{
    if (b64.size() != 44 || b64[43] != '=') {
        throw std::runtime_error("a key is 44 base64 characters");
    }
    std::array<u8, 33> out{};
    usize o = 0;
    for (usize i = 0; i < 44; i += 4) {
        u32 v = 0;
        for (usize j = 0; j < 4; ++j) {
            char const c = b64[i + j];
            int const s = c == '=' ? 0 : base64_sextet(c);
            if (s < 0) {
                throw std::runtime_error("bad base64 in key");
            }
            v = (v << 6U) | static_cast<u32>(s);
        }
        for (usize j = 0; j < 3 && o < out.size(); ++j) {
            out.at(o++) = static_cast<u8>(v >> (16U - (8U * j)));
        }
    }
    std::array<u8, 32> k{};
    std::memcpy(k.data(), out.data(), k.size());
    return k;
}

} // namespace styx::netns
