#include "styx/os/sd_notify.hpp"

#include "styx/core/types.hpp"
#include "styx/os/fd.hpp"

#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#include <gtest/gtest.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <string>
#include <string_view>
#include <system_error>

namespace styx::os {
namespace {

// A datagram socket standing in for systemd's notification socket.
// `name` is a path, or an abstract name with a leading '@'.
Fd listen_on(std::string const& name)
{
    Fd fd(::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0));
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(&addr.sun_path[0], name.data(), name.size());
    if (name.starts_with('@')) {
        addr.sun_path[0] = '\0';
    }
    auto const len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + name.size());
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): sockaddr API
    if (::bind(fd.get(), reinterpret_cast<sockaddr const*>(&addr), len) != 0) {
        ADD_FAILURE() << "bind " << name << ": " << std::generic_category().message(errno);
    }
    return fd;
}

std::string receive(Fd const& fd)
{
    std::array<char, 256> buf{};
    ssize_t const n = ::recv(fd.get(), buf.data(), buf.size(), MSG_DONTWAIT);
    return n < 0 ? std::string("<nothing>") : std::string(buf.data(), static_cast<usize>(n));
}

TEST(SdNotifyTest, SendsOneDatagramToAPath)
{
    std::string const path = ::testing::TempDir() + "styx-notify-" + std::to_string(::getpid());
    ::unlink(path.c_str());
    Fd const server = listen_on(path);
    ASSERT_TRUE(sd_notify(path, "READY=1").has_value());
    EXPECT_EQ(receive(server), "READY=1");
    ::unlink(path.c_str());
}

TEST(SdNotifyTest, SendsToAnAbstractSocket)
{
    std::string const name = "@styx-notify-test-" + std::to_string(::getpid());
    Fd const server = listen_on(name);
    ASSERT_TRUE(sd_notify(name, "WATCHDOG=1").has_value());
    EXPECT_EQ(receive(server), "WATCHDOG=1");
}

TEST(SdNotifyTest, NoListenerIsAnError)
{
    std::string const path = ::testing::TempDir() + "styx-notify-none";
    ::unlink(path.c_str());
    auto r = sd_notify(path, "READY=1");
    ASSERT_FALSE(r.has_value());
    EXPECT_STREQ(r.error().call, "sendto");
    EXPECT_EQ(r.error().code, ENOENT);
}

TEST(SdNotifyTest, RejectsNamesThatDoNotFit)
{
    EXPECT_EQ(sd_notify("", "READY=1").error().code, ENAMETOOLONG);
    std::string const long_path(sizeof(sockaddr_un::sun_path), 'x');
    EXPECT_EQ(sd_notify(long_path, "READY=1").error().code, ENAMETOOLONG);
}

} // namespace
} // namespace styx::os
