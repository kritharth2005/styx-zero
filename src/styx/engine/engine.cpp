#include "styx/engine/engine.hpp"

#include "styx/crypto/cpu_dispatch.hpp"
#include "styx/engine/args.hpp"
#include "styx/engine/config.hpp"
#include "styx/engine/control.hpp"
#include "styx/engine/exit_code.hpp"
#include "styx/engine/interim_config.hpp"
#include "styx/engine/log.hpp"
#include "styx/engine/reconcile.hpp"
#include "styx/engine/runtime.hpp"
#include "styx/engine/startup.hpp"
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
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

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

void print(int fd, std::string_view text) noexcept
{
    [[maybe_unused]] auto const r = os::write_all(fd, std::span(text.data(), text.size()));
}

} // namespace

int run(std::span<char* const> argv, session::RandomSource& rng) noexcept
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

    // Step 4: config (§9.1). Invalid, or not owned by root, or readable by
    // others: exit 2. The parse buffer is zeroized by the source.
    std::optional<EngineConfig> cfg;
    {
        InterimConfigFile source{std::string(args->config_path)};
        auto loaded = source.load();
        if (!loaded) {
            if (loaded.error().line != 0) {
                log({"config: line ", Num(loaded.error().line), ": ", loaded.error().message});
            } else {
                log({"config: ", loaded.error().message});
            }
            return exit_usage;
        }
        cfg.emplace(std::move(*loaded));
    }

    // Step 5: one-time global init, before any other thread exists
    // (decision 0018), and this thread's liburcu registration.
    crypto::init_cpu_dispatch();
    session::RcuThread const rcu;

    auto const signals = os::SignalFd::create({SIGTERM, SIGINT, SIGHUP});
    if (!signals) {
        log_error("signals", signals.error());
        return exit_failure;
    }

    // Steps 6 and 7: allocation and I/O. The config's secrets are in locked
    // memory afterwards; the config itself is destroyed.
    std::unique_ptr<Runtime> rt = build_runtime(*cfg, rng);
    cfg.reset();
    if (!rt) {
        return exit_failure;
    }

    // Step 8: reconcile.
    if (!reconcile(*rt)) {
        return exit_failure;
    }

    // The control loop's own state, before READY like everything else.
    ControlPtr control = make_control(*rt, *signals);
    if (!control) {
        return exit_failure;
    }

    // Step 9: threads.
    std::vector<std::thread> threads;
    if (!start_threads(*rt, threads)) {
        stop_threads(*rt, threads);
        return exit_failure;
    }

    // Step 10: tell systemd, then run the control loop.
    if (auto const sock = os::notify_socket_from_env(); !sock.empty()) {
        if (auto r = os::sd_notify(sock, "READY=1"); !r) {
            log_error("notify", r.error());
            stop_threads(*rt, threads);
            return exit_failure;
        }
    }
    log({"ready"});

    int const code = run_control(*rt, *control);
    stop_threads(*rt, threads);
    log_summary(*rt);
    return code;
}

} // namespace styx::engine
