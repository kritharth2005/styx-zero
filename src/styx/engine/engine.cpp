#include "styx/engine/engine.hpp"

#include "styx/crypto/cpu_dispatch.hpp"
#include "styx/engine/args.hpp"
#include "styx/engine/exit_code.hpp"
#include "styx/engine/log.hpp"
#include "styx/os/error.hpp"
#include "styx/os/flock.hpp"
#include "styx/os/io.hpp"
#include "styx/os/sd_notify.hpp"
#include "styx/os/signals.hpp"
#include "styx/os/thread.hpp"
#include "styx/session/random.hpp"
#include "styx/session/rcu.hpp"

#include <signal.h> // NOLINT(modernize-deprecated-headers): SIGHUP is POSIX
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <span>
#include <string>
#include <string_view>

namespace styx::engine {
namespace {

#ifndef STYX_VERSION
#error "STYX_VERSION must be defined by the build"
#endif

// systemd's RuntimeDirectory=styx sets $RUNTIME_DIRECTORY to /run/styx
// (feature 2 §8.4). Without systemd, the same directory is used. Tests set
// the variable to a private directory, so they need no root.
std::string runtime_directory()
{
    // NOLINTNEXTLINE(concurrency-mt-unsafe): read before any other thread exists
    char const* const env = std::getenv("RUNTIME_DIRECTORY");
    std::string_view dir = env != nullptr && *env != '\0' ? env : "/run/styx";
    // systemd separates several directories with ':'; the engine asks for one.
    dir = dir.substr(0, dir.find(':'));
    return std::string(dir);
}

std::string_view signal_name(int signo) noexcept
{
    switch (signo) {
    case SIGTERM:
        return "SIGTERM";
    case SIGINT:
        return "SIGINT";
    case SIGHUP:
        return "SIGHUP";
    default:
        return "signal";
    }
}

void print(int fd, std::string_view text) noexcept
{
    [[maybe_unused]] auto const r = os::write_all(fd, std::span(text.data(), text.size()));
}

} // namespace

int run(std::span<char* const> argv,
        // The handshake thread takes the random source when it is built
        // (M3); M0 only fixes which source each program passes in.
        [[maybe_unused]] session::RandomSource& rng) noexcept
{
    // Step 1: signals. Every thread started later inherits the mask; the
    // control thread (this one) reads SIGTERM, SIGINT and SIGHUP from a
    // signalfd.
    if (auto r = os::block_all_signals(); !r) {
        log_error("signals", r.error());
        return exit_failure;
    }
    if (auto r = os::ignore_sigpipe(); !r) {
        log_error("signals", r.error());
        return exit_failure;
    }
    if (auto r = os::set_thread_name("styx-ctl"); !r) {
        log_error("thread name", r.error());
        return exit_failure;
    }

    // Step 2: arguments.
    auto const args = parse_args(argv);
    if (!args) {
        if (args.error().arg.empty()) {
            log({args.error().message});
        } else {
            log({args.error().message, " ", args.error().arg});
        }
        print(STDERR_FILENO, usage_text);
        return exit_usage;
    }
    if (args->command == Command::help) {
        print(STDOUT_FILENO, usage_text);
        return exit_ok;
    }
    if (args->command == Command::version) {
        print(STDOUT_FILENO, "styx-engine " STYX_VERSION "\n");
        return exit_ok;
    }

    // Step 3: single-instance lock. Held until this function returns; the
    // kernel releases it if the process dies first.
    std::string const dir = runtime_directory();
    std::string const lock_path = dir + "/engine.lock";
    if (auto r = os::ensure_directory(dir.c_str()); !r) {
        log_error("lock", r.error());
        return exit_failure;
    }
    auto lock = os::lock_exclusive(lock_path.c_str());
    if (!lock) {
        if (lock.error().code == EWOULDBLOCK) {
            log({"lock: ", lock_path, " is held by another styx-engine"});
            return exit_usage;
        }
        log_error("lock", lock.error());
        return exit_failure;
    }

    // Step 4: config. The interim config file (§9.1) is read from M3;
    // until then --config is required but not read.

    // Step 5: one-time global init, before any other thread exists
    // (decision 0018), and this thread's liburcu registration.
    crypto::init_cpu_dispatch();
    session::RcuThread const rcu;

    // Steps 6 to 9 (allocation, I/O, reconcile, threads) arrive in M1 to M4.

    auto const signals = os::SignalFd::create({SIGTERM, SIGINT, SIGHUP});
    if (!signals) {
        log_error("signals", signals.error());
        return exit_failure;
    }

    // Step 10: tell systemd, then run the control loop.
    if (auto const sock = os::notify_socket_from_env(); !sock.empty()) {
        if (auto r = os::sd_notify(sock, "READY=1"); !r) {
            log_error("notify", r.error());
            return exit_failure;
        }
    }
    log({"ready"});

    for (;;) {
        auto const signo = signals->wait();
        if (!signo) {
            log_error("signals", signo.error());
            return exit_failure;
        }
        if (*signo == SIGHUP) {
            // Reload belongs to a later feature (§8.2).
            log({"SIGHUP ignored"});
            continue;
        }
        log({"stopping on ", signal_name(*signo)});
        return exit_ok;
    }
}

} // namespace styx::engine
