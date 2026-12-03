// styx_seccomp_probe WHAT: makes one system call that styx_seccomp_exec
// must kill (socket, socketpair, io_uring, tunsetiff, tunsetqueue), or none
// ("none"). The release-audit controls run it to show the filter works, so
// that a passing CF-1 check is not vacuous. Test code only.

#include <linux/if_tun.h>
#include <linux/io_uring.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <array>
#include <cstdio>
#include <span>
#include <string_view>

int main(int argc, char** argv)
{
    std::span<char*> const args(argv, static_cast<std::size_t>(argc));
    if (args.size() != 2) {
        std::fprintf(stderr, "usage: styx_seccomp_probe socket|socketpair|io_uring|"
                             "tunsetiff|tunsetqueue|none\n");
        return 2;
    }
    std::string_view const what = args[1];
    // The results are irrelevant: under the filter, none of these returns.
    if (what == "socket") {
        ::socket(AF_INET, SOCK_DGRAM, 0);
    } else if (what == "socketpair") {
        std::array<int, 2> fds{};
        ::socketpair(AF_UNIX, SOCK_STREAM, 0, fds.data());
    } else if (what == "io_uring") {
        io_uring_params params{};
        ::syscall(SYS_io_uring_setup, 1, &params);
    } else if (what == "tunsetiff") {
        std::array<char, 64> ifr{};
        // ioctl(2) is variadic by definition.
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg)
        ::ioctl(-1, TUNSETIFF, ifr.data());
    } else if (what == "tunsetqueue") {
        std::array<char, 64> ifr{};
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg)
        ::ioctl(-1, TUNSETQUEUE, ifr.data());
    } else if (what != "none") {
        std::fprintf(stderr, "styx_seccomp_probe: unknown probe %.*s\n",
                     static_cast<int>(what.size()), what.data());
        return 2;
    }
    std::printf("styx_seccomp_probe: %.*s survived\n", static_cast<int>(what.size()), what.data());
    return 0;
}
