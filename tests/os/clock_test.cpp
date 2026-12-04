#include "styx/os/clock.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"

#include <linux/bpf_common.h>
#include <linux/filter.h>
#include <linux/prctl.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h> // NOLINT(modernize-deprecated-headers): clock_gettime
#include <unistd.h>

#include <gtest/gtest.h>

#include <array>
#include <cerrno>
#include <cstddef>

namespace styx::os {
namespace {

TEST(ClockTest, BoottimeIsMonotonicAndNotBehindMonotonic)
{
    MonoTime const a = boottime_now();
    MonoTime const b = boottime_now();
    EXPECT_GE(b, a);
    timespec mono{};
    ASSERT_EQ(::clock_gettime(CLOCK_MONOTONIC, &mono), 0); // NOLINT(misc-include-cleaner)
    MonoTime const c = boottime_now();
    // BOOTTIME = MONOTONIC + time suspended.
    EXPECT_GE(c.ns, (static_cast<i64>(mono.tv_sec) * ns_per_s) + mono.tv_nsec);
}

// Child exit codes of the K2 probe.
constexpr int k2_ok = 0;
constexpr int k2_filter_inactive = 10;
constexpr int k2_boottime_enters_kernel = 11;
constexpr int k2_no_vdso_clock = 12;
constexpr int k2_setup_failed = 13;

// In the child: make every clock_gettime system call fail with EPERM, then
// read the clocks through the C library. A read that succeeds was served
// by the vDSO without entering the kernel.
[[noreturn]] void k2_child()
{
    constexpr unsigned errno_eperm = SECCOMP_RET_ERRNO | static_cast<unsigned>(EPERM);
    auto const stmt = [](unsigned short code, unsigned k) {
        return sock_filter{.code = code, .jt = 0, .jf = 0, .k = k};
    };
    auto const jeq = [](unsigned k, unsigned char jt, unsigned char jf) {
        return sock_filter{.code = static_cast<unsigned short>(BPF_JMP | BPF_JEQ | BPF_K),
                           .jt = jt,
                           .jf = jf,
                           .k = k};
    };
    // NOLINTBEGIN(hicpp-signed-bitwise): the kernel's BPF opcode macros
    std::array filter{
        stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
        jeq(SYS_clock_gettime, 2, 0),
#ifdef SYS_clock_gettime64
        jeq(SYS_clock_gettime64, 1, 0),
#else
        jeq(SYS_clock_gettime, 1, 0),
#endif
        stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        stmt(BPF_RET | BPF_K, errno_eperm),
    };
    // NOLINTEND(hicpp-signed-bitwise)
    sock_fprog prog{.len = static_cast<unsigned short>(filter.size()), .filter = filter.data()};
    // prctl(2) and syscall(2) are variadic by definition. Tidy attributes the
    // CLOCK_* constants to <linux/time.h>, which clashes with <time.h>.
    // NOLINTBEGIN(cppcoreguidelines-pro-type-vararg,misc-include-cleaner)
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
        ::syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) {
        ::_exit(k2_setup_failed);
    }
    timespec ts{};
    // The filter works: the system call itself is refused.
    if (::syscall(SYS_clock_gettime, CLOCK_BOOTTIME, &ts) != -1 || errno != EPERM) {
        ::_exit(k2_filter_inactive);
    }
    if (::clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        ::_exit(k2_no_vdso_clock);
    }
    // NOLINTEND(cppcoreguidelines-pro-type-vararg,misc-include-cleaner)
    if (::clock_gettime(CLOCK_BOOTTIME, &ts) != 0) { // NOLINT(misc-include-cleaner)
        ::_exit(k2_boottime_enters_kernel);
    }
    ::_exit(k2_ok);
}

// Check K2 (feature 2 §0, decision 0021): reading CLOCK_BOOTTIME does not
// enter the kernel. If no clock is served by the vDSO here (a virtual
// machine whose clocksource has no vDSO support), CLOCK_MONOTONIC would not
// help either, so the test is skipped with a note rather than failed.
TEST(ClockTest, K2BoottimeIsReadWithoutASystemCall)
{
    pid_t const pid = ::fork();
    ASSERT_GE(pid, 0);
    if (pid == 0) {
        k2_child();
    }
    int status = 0;
    ASSERT_EQ(::waitpid(pid, &status, 0), pid);
    ASSERT_TRUE(WIFEXITED(status)) << "status " << status;
    int const code = WEXITSTATUS(status);
    if (code == k2_no_vdso_clock) {
        GTEST_SKIP() << "no clock is read through the vDSO on this host (clocksource)";
    }
    EXPECT_NE(code, k2_setup_failed) << "could not install the seccomp filter";
    EXPECT_NE(code, k2_filter_inactive) << "the filter did not refuse clock_gettime";
    EXPECT_NE(code, k2_boottime_enters_kernel)
        << "CLOCK_BOOTTIME enters the kernel while CLOCK_MONOTONIC does not: K2 fallback";
    EXPECT_EQ(code, k2_ok);
}

} // namespace
} // namespace styx::os
