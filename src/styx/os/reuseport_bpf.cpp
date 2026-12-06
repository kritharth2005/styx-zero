#include "styx/os/reuseport_bpf.hpp"
#include "styx/os/inject.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"
#include "styx/os/error.hpp"

#include <linux/bpf_common.h>
#include <linux/filter.h>
#include <sys/socket.h>

#include <array>
#include <cerrno>
#include <expected>
#include <span>

namespace styx::os {
namespace {

constexpr sock_filter stmt(u16 code, u32 k) noexcept
{
    return sock_filter{.code = code, .jt = 0, .jf = 0, .k = k};
}

} // namespace

std::array<sock_filter, steering_program_size> steering_program(u32 workers) noexcept
{
    STYX_ASSERT(workers >= 1);
    STYX_ASSERT(workers <= 64);
    // The header word of a data message: type 4 in the first byte, three
    // zero bytes (feature 1 §1.2), loaded big-endian.
    constexpr u32 data_word = 0x04000000;
    // Any answer >= the group size makes the kernel use its own hash.
    constexpr u32 fallback = ~u32{0};
    return {
        stmt(BPF_LD | BPF_W | BPF_ABS, 0),
        // To instruction 2 if equal, else to 2 + 3 = 5.
        sock_filter{.code = BPF_JMP | BPF_JEQ | BPF_K, .jt = 0, .jf = 3, .k = data_word},
        stmt(BPF_LD | BPF_B | BPF_ABS, 4),
        stmt(BPF_ALU | BPF_MOD | BPF_K, workers),
        stmt(BPF_RET | BPF_A, 0),
        stmt(BPF_RET | BPF_K, fallback),
    };
}

std::expected<void, Error> attach_reuseport_cbpf(int fd,
                                                 std::span<sock_filter const> program) noexcept
{
    sock_fprog const prog{
        .len = static_cast<unsigned short>(program.size()),
        // The kernel only reads it; the struct's field is not const.
        .filter = const_cast<sock_filter*>(program.data()), // NOLINT(*-const-cast)
    };
    if (injected("setsockopt SO_ATTACH_REUSEPORT_CBPF") ||
        ::setsockopt(fd, SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, &prog, sizeof prog) != 0) {
        return std::unexpected(Error{.call = "setsockopt SO_ATTACH_REUSEPORT_CBPF", .code = errno});
    }
    return {};
}

} // namespace styx::os
