#include "styx/os/tun.hpp"
#include "styx/os/inject.hpp"

#include "styx/core/types.hpp"
#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <system_error>

namespace styx::os {
namespace {

std::expected<ifreq, Error> request_for(std::string_view name) noexcept
{
    ifreq ifr{};
    if (name.empty() || name.size() > max_interface_name) {
        return std::unexpected(Error{.call = "interface name", .code = EINVAL});
    }
    std::memcpy(static_cast<void*>(&ifr.ifr_name[0]), name.data(), name.size());
    return ifr;
}

// Whether the file at `path` contains `needle` within its first 1 KiB
// (fdinfo files are a few lines).
bool file_contains(std::string const& path, std::string_view needle) noexcept
{
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): open(2) has an optional mode
    Fd const fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (!fd.valid()) {
        return false;
    }
    std::array<char, 1024> buf{};
    usize used = 0;
    while (used < buf.size()) {
        ssize_t const n = ::read(fd.get(), std::span(buf).subspan(used).data(), buf.size() - used);
        if (n <= 0) {
            break;
        }
        used += static_cast<usize>(n);
    }
    return std::string_view(buf.data(), used).find(needle) != std::string_view::npos;
}

bool numeric(std::string_view v) noexcept
{
    return !v.empty() && v.find_first_not_of("0123456789") == std::string_view::npos;
}

// readdir(3) is not thread-safe for one directory stream shared between
// threads; each stream here is local to its call.
dirent const* next_entry(DIR* d) noexcept
{
    return ::readdir(d); // NOLINT(concurrency-mt-unsafe): see above
}

} // namespace

std::expected<Fd, Error> open_tun_queue(std::string_view name, bool multi_queue,
                                        bool vnet_hdr) noexcept
{
    auto ifr = request_for(name);
    if (!ifr) {
        return std::unexpected(ifr.error());
    }
    // open(2) has an optional mode.
    // NOLINTBEGIN(cppcoreguidelines-pro-type-vararg)
    Fd fd(injected("open /dev/net/tun") ? -1
                                        : ::open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC));
    // NOLINTEND(cppcoreguidelines-pro-type-vararg)
    if (!fd.valid()) {
        return std::unexpected(Error{.call = "open /dev/net/tun", .code = errno});
    }
    int flags = IFF_TUN | IFF_NO_PI;
    if (multi_queue) {
        flags |= IFF_MULTI_QUEUE;
    }
    if (vnet_hdr) {
        flags |= IFF_VNET_HDR;
    }
    ifr->ifr_flags = static_cast<short>(flags); // NOLINT(*-union-access): the ioctl API
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): ioctl(2) is variadic
    if (injected("ioctl TUNSETIFF") || ::ioctl(fd.get(), TUNSETIFF, &*ifr) != 0) {
        return std::unexpected(Error{.call = "ioctl TUNSETIFF", .code = errno});
    }
    return fd;
}

std::expected<void, Error> set_tun_vnet_header(int fd) noexcept
{
    constexpr int virtio_net_hdr_size = 10; // struct virtio_net_hdr, no num_buffers
    int size = virtio_net_hdr_size;
    int le = 1;
    // NOLINTBEGIN(cppcoreguidelines-pro-type-vararg): ioctl(2) is variadic
    if (injected("ioctl TUNSETVNETHDRSZ") || ::ioctl(fd, TUNSETVNETHDRSZ, &size) != 0) {
        return std::unexpected(Error{.call = "ioctl TUNSETVNETHDRSZ", .code = errno});
    }
    if (injected("ioctl TUNSETVNETLE") || ::ioctl(fd, TUNSETVNETLE, &le) != 0) {
        return std::unexpected(Error{.call = "ioctl TUNSETVNETLE", .code = errno});
    }
    // NOLINTEND(cppcoreguidelines-pro-type-vararg)
    return {};
}

std::expected<u32, Error> set_tun_offloads(int fd, bool want) noexcept
{
    using namespace tun_offload;
    constexpr std::array<u32, 3> order{csum | tso4 | tso6 | uso4 | uso6, csum | tso4 | tso6, 0};
    int last = 0;
    for (u32 const flags : order) {
        if (!want && flags != 0) {
            continue;
        }
        // The fault points stand for a kernel that refuses: "USO" the
        // first set, "TSO" the second (Feature 4 §11.2, fallbacks).
        bool const refused = (flags == order[0] && injected("ioctl TUNSETOFFLOAD uso")) ||
                             (flags == order[1] && injected("ioctl TUNSETOFFLOAD tso"));
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): ioctl(2) is variadic
        if (!refused && ::ioctl(fd, TUNSETOFFLOAD, static_cast<unsigned long>(flags)) == 0) {
            return flags;
        }
        last = refused ? EINVAL : errno;
    }
    return std::unexpected(Error{.call = "ioctl TUNSETOFFLOAD", .code = last});
}

std::expected<void, Error> set_mtu_and_up(std::string_view name, u32 mtu) noexcept
{
    auto ifr = request_for(name);
    if (!ifr) {
        return std::unexpected(ifr.error());
    }
    // Interface ioctls go through any socket.
    Fd const sock(injected("socket") ? -1 : ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
    if (!sock.valid()) {
        return std::unexpected(Error{.call = "socket", .code = errno});
    }
    ifr->ifr_mtu = static_cast<int>(mtu); // NOLINT(*-union-access): the ioctl API
    // NOLINTBEGIN(cppcoreguidelines-pro-type-vararg): ioctl(2) is variadic
    if (injected("ioctl SIOCSIFMTU") || ::ioctl(sock.get(), SIOCSIFMTU, &*ifr) != 0) {
        return std::unexpected(Error{.call = "ioctl SIOCSIFMTU", .code = errno});
    }
    if (injected("ioctl SIOCGIFFLAGS") || ::ioctl(sock.get(), SIOCGIFFLAGS, &*ifr) != 0) {
        return std::unexpected(Error{.call = "ioctl SIOCGIFFLAGS", .code = errno});
    }
    ifr->ifr_flags = static_cast<short>(ifr->ifr_flags | IFF_UP); // NOLINT(*-union-access)
    if (injected("ioctl SIOCSIFFLAGS") || ::ioctl(sock.get(), SIOCSIFFLAGS, &*ifr) != 0) {
        return std::unexpected(Error{.call = "ioctl SIOCSIFFLAGS", .code = errno});
    }
    // NOLINTEND(cppcoreguidelines-pro-type-vararg)
    return {};
}

usize tun_holders(std::string_view name, std::span<pid_t> out) noexcept
{
    // The kernel prints "iff:\t<name>" in the fdinfo of a TUN queue.
    std::string const line = "iff:\t" + std::string(name) + "\n";
    pid_t const self = ::getpid();
    usize found = 0;
    DIR* const proc = ::opendir("/proc");
    if (proc == nullptr) {
        return 0;
    }
    while (dirent const* const p = next_entry(proc)) {
        std::string_view const pid_text(static_cast<char const*>(p->d_name));
        pid_t pid = 0;
        if (!numeric(pid_text) ||
            std::from_chars(pid_text.data(), pid_text.data() + pid_text.size(), pid).ec !=
                std::errc{} ||
            pid == self) {
            continue;
        }
        std::string const dir = "/proc/" + std::string(pid_text) + "/fdinfo";
        DIR* const fds = ::opendir(dir.c_str());
        if (fds == nullptr) {
            continue; // gone, or not ours to read
        }
        bool holds = false;
        while (dirent const* const f = next_entry(fds)) {
            std::string_view const fd_text(static_cast<char const*>(f->d_name));
            if (numeric(fd_text) && file_contains(dir + "/" + std::string(fd_text), line)) {
                holds = true;
                break;
            }
        }
        ::closedir(fds);
        if (holds) {
            if (found < out.size()) {
                out[found] = pid;
            }
            ++found;
        }
    }
    ::closedir(proc);
    return found;
}

std::expected<usize, Error> read_packet(int fd, std::span<u8> buf) noexcept
{
    for (;;) {
        ssize_t const n = ::read(fd, buf.data(), buf.size());
        if (n >= 0) {
            return static_cast<usize>(n);
        }
        if (errno == EAGAIN) {
            return 0;
        }
        if (errno != EINTR) {
            return std::unexpected(Error{.call = "read tun", .code = errno});
        }
    }
}

// NOLINTNEXTLINE(misc-include-cleaner): iovec, from <sys/uio.h>
std::expected<usize, Error> read_packetv(int fd, std::span<iovec const> iov) noexcept
{
    for (;;) {
        ssize_t const n = ::readv(fd, iov.data(), static_cast<int>(iov.size()));
        if (n >= 0) {
            return static_cast<usize>(n);
        }
        if (errno == EAGAIN) {
            return 0;
        }
        if (errno != EINTR) {
            return std::unexpected(Error{.call = "read tun", .code = errno});
        }
    }
}

// NOLINTNEXTLINE(misc-include-cleaner): iovec, from <sys/uio.h>
std::expected<bool, Error> write_packetv(int fd, std::span<iovec const> iov) noexcept
{
    for (;;) {
        ssize_t const n = ::writev(fd, iov.data(), static_cast<int>(iov.size()));
        if (n >= 0) {
            return true;
        }
        if (errno == EAGAIN) {
            return false;
        }
        if (errno != EINTR) {
            return std::unexpected(Error{.call = "write tun", .code = errno});
        }
    }
}

std::expected<bool, Error> write_packet(int fd, std::span<u8 const> pkt) noexcept
{
    for (;;) {
        ssize_t const n = ::write(fd, pkt.data(), pkt.size());
        if (n >= 0) {
            return true;
        }
        if (errno == EAGAIN) {
            return false;
        }
        if (errno != EINTR) {
            return std::unexpected(Error{.call = "write tun", .code = errno});
        }
    }
}

} // namespace styx::os
