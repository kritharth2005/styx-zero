// styx_seccomp_exec PROGRAM [ARGS...]: runs PROGRAM under a seccomp filter
// that kills it on any attempt to create a socket or a TUN device (feature
// 2 §10, CF-1; decision 0019), inside an empty network namespace when one
// can be made. Release-audit test tool; test code only.
//
// Killed calls: socket, socketpair, socketcall (i386), io_uring_setup
// (io_uring can create sockets without socket()), and ioctl with
// TUNSETIFF or TUNSETQUEUE (what makes or attaches a TUN device). A program
// that tries any of them dies with SIGSYS, which this tool reports and
// turns into exit status 128 + SIGSYS. Otherwise it exits with the
// program's own status.

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/if_tun.h>
#include <linux/seccomp.h>
#include <net/if.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <span>
#include <string>
#include <vector>

namespace {

#if defined(__x86_64__)
constexpr unsigned audit_arch = AUDIT_ARCH_X86_64;
#elif defined(__i386__)
constexpr unsigned audit_arch = AUDIT_ARCH_I386;
#elif defined(__aarch64__)
constexpr unsigned audit_arch = AUDIT_ARCH_AARCH64;
#else
#error "styx_seccomp_exec: add this architecture's AUDIT_ARCH"
#endif

constexpr unsigned kill_process = SECCOMP_RET_KILL_PROCESS;
constexpr unsigned allow = SECCOMP_RET_ALLOW;

sock_filter stmt(unsigned short code, unsigned k)
{
    return sock_filter{code, 0, 0, k};
}

sock_filter jump(unsigned short code, unsigned k, unsigned char jt, unsigned char jf)
{
    return sock_filter{code, jt, jf, k};
}

std::vector<sock_filter> build_filter()
{
    std::vector<sock_filter> f;
    auto kill_if_nr = [&](long nr) {
        f.push_back(jump(BPF_JMP | BPF_JEQ | BPF_K, static_cast<unsigned>(nr), 0, 1));
        f.push_back(stmt(BPF_RET | BPF_K, kill_process));
    };
    // A system call made through another ABI would bypass the numbers below.
    f.push_back(stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)));
    f.push_back(jump(BPF_JMP | BPF_JEQ | BPF_K, audit_arch, 1, 0));
    f.push_back(stmt(BPF_RET | BPF_K, kill_process));
    f.push_back(stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)));
#if defined(__x86_64__)
    // x32 system calls share the x86-64 audit arch, with bit 30 set.
    f.push_back(jump(BPF_JMP | BPF_JGE | BPF_K, 0x40000000U, 0, 1));
    f.push_back(stmt(BPF_RET | BPF_K, kill_process));
#endif
    kill_if_nr(SYS_socket);
    kill_if_nr(SYS_socketpair);
    kill_if_nr(SYS_io_uring_setup);
#ifdef SYS_socketcall
    kill_if_nr(SYS_socketcall);
#endif
    // ioctl(fd, TUNSETIFF or TUNSETQUEUE, ...): the request is argument 1;
    // its low 32 bits hold the whole request number.
    constexpr unsigned arg1_low = offsetof(seccomp_data, args) + sizeof(__u64) +
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
                                  0;
#else
                                  4;
#endif
    f.push_back(jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_ioctl, 0, 5));
    f.push_back(stmt(BPF_LD | BPF_W | BPF_ABS, arg1_low));
    f.push_back(jump(BPF_JMP | BPF_JEQ | BPF_K, TUNSETIFF, 2, 0));
    f.push_back(jump(BPF_JMP | BPF_JEQ | BPF_K, TUNSETQUEUE, 1, 0));
    f.push_back(stmt(BPF_RET | BPF_K, allow));
    f.push_back(stmt(BPF_RET | BPF_K, kill_process));
    f.push_back(stmt(BPF_RET | BPF_K, allow));
    return f;
}

// An empty network namespace: a new user namespace makes this possible
// without root; as root, a plain network namespace is enough. Reports what
// it got, with the interfaces it sees (an empty one has only "lo").
void enter_empty_netns()
{
    char const* how = nullptr;
    if (::unshare(CLONE_NEWUSER | CLONE_NEWNET) == 0) {
        how = "new user and network namespace";
    } else if (int const e = errno; ::geteuid() == 0 && ::unshare(CLONE_NEWNET) == 0) {
        how = "new network namespace (root)";
    } else {
        std::fprintf(stderr,
                     "styx_seccomp_exec: network namespace: unavailable (%s); "
                     "the seccomp filter still applies\n",
                     std::strerror(e));
        return;
    }
    std::string names;
    // `struct`: if_nameindex is also the name of the function.
    if (struct if_nameindex* const list = ::if_nameindex(); list != nullptr) {
        for (struct if_nameindex const* p = list; p->if_index != 0; ++p) {
            names += names.empty() ? "" : ",";
            names += p->if_name;
        }
        ::if_freenameindex(list);
    }
    std::fprintf(stderr, "styx_seccomp_exec: network namespace: %s, interfaces: %s\n", how,
                 names.c_str());
}

} // namespace

int main(int argc, char** argv)
{
    std::span<char*> const args(argv, static_cast<std::size_t>(argc));
    if (args.size() < 2) {
        std::fprintf(stderr, "usage: styx_seccomp_exec PROGRAM [ARGS...]\n");
        return 125;
    }
    enter_empty_netns();
    auto filter = build_filter();

    pid_t const child = ::fork();
    if (child < 0) {
        std::perror("styx_seccomp_exec: fork");
        return 125;
    }
    if (child == 0) {
        sock_fprog prog{static_cast<unsigned short>(filter.size()), filter.data()};
        if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
            ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
            std::perror("styx_seccomp_exec: seccomp");
            ::_exit(125);
        }
        ::execv(args[1], &args[1]);
        std::perror("styx_seccomp_exec: execv");
        ::_exit(125);
    }
    int status = 0;
    while (::waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) {
            std::perror("styx_seccomp_exec: waitpid");
            return 125;
        }
    }
    if (WIFSIGNALED(status)) {
        int const sig = WTERMSIG(status);
        std::fprintf(stderr, "styx_seccomp_exec: killed by signal %d%s\n", sig,
                     sig == SIGSYS ? " (SIGSYS: a forbidden system call)" : "");
        return 128 + sig;
    }
    return WEXITSTATUS(status);
}
