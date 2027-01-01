// The fault points of the fault-point build (feature 2 M4; decision 0025):
// definitions for styx::os::fault_point and styx::engine::worker_fault_point,
// which only the STYX_FAULT_POINTS=1 copies of the libraries call.

#include "hooks.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/engine/inject.hpp"
#include "styx/os/clock.hpp"
#include "styx/os/inject.hpp"

#include <fcntl.h>
#include <sys/types.h>
#include <time.h> // NOLINT(modernize-deprecated-headers): nanosleep is POSIX
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <optional>
#include <span>
#include <vector>

namespace styx::testhooks {
namespace {

// Set once by arm_faults before any engine thread exists; read-only after.
struct Armed {
    u64 fail_call = 0; // 0: none
    std::optional<u32> wedge_worker;
    i64 wedge_after_ns = 0;
    i64 wedge_for_ns = 0; // 0: for good
    std::optional<u32> stall_peer;
    i64 stall_ns = 0;
};
Armed armed; // NOLINT(*-avoid-non-const-global-variables): set before the engine's threads start

// One sealed counter block (Feature 5 §11.2), as the log file stores it.
struct NonceBlock {
    u32 index = 0;
    u32 count = 0;
    u64 first = 0;
};
constexpr usize nonce_capacity = usize{1} << 22U; // 64 MiB

// NOLINTBEGIN(*-avoid-non-const-global-variables): shared by the engine's threads
std::vector<NonceBlock> nonces; // sized by arm_faults, before the workers start
std::atomic<usize> nonce_n{0};
std::atomic<u64> calls{0};           // fault points reached
std::atomic<i64> first_wakeup_ns{0}; // the wedged worker's first wakeup
std::atomic<bool> stalled{false};    // a bounded wedge has run
std::atomic<i64> last_stall_ns{0};   // the last stolen-job stall
// NOLINTEND(*-avoid-non-const-global-variables)

void say(char const* text, u64 a, char const* b) noexcept
{
    std::array<char, 160> line{};
    // A fixed buffer, no allocation.
    // NOLINTBEGIN(cppcoreguidelines-pro-type-vararg)
    int const n =
        std::snprintf(line.data(), line.size(), text, static_cast<unsigned long long>(a), b);
    // NOLINTEND(cppcoreguidelines-pro-type-vararg)
    if (n > 0) {
        [[maybe_unused]] auto const w = ::write(STDERR_FILENO, line.data(), static_cast<usize>(n));
    }
}

} // namespace

bool arm_faults(HookOptions const& hooks) noexcept
{
    if (hooks.nonce_log) {
        nonces.resize(nonce_capacity);
    }
    armed.fail_call = hooks.fail_call.value_or(0);
    armed.wedge_worker = hooks.wedge_worker;
    armed.wedge_after_ns = static_cast<i64>(hooks.wedge_after_ms) * 1'000'000;
    armed.wedge_for_ns = static_cast<i64>(hooks.wedge_for_ms) * 1'000'000;
    armed.stall_peer = hooks.stall_peer;
    armed.stall_ns = static_cast<i64>(hooks.stall_ms) * 1'000'000;
    return true;
}

bool write_nonce_log(HookOptions const& hooks) noexcept
{
    if (!hooks.nonce_log || nonces.empty()) {
        return true;
    }
    usize const n = nonce_n.load(std::memory_order_acquire);
    usize const kept = std::min(n, nonce_capacity);
    auto const bytes = std::as_bytes(std::span(nonces).first(kept));
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): open(2)
    int const fd = ::open(hooks.nonce_log->c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    bool ok =
        fd >= 0 && ::write(fd, bytes.data(), bytes.size()) == static_cast<ssize_t>(bytes.size());
    if (fd >= 0) {
        ok = ::close(fd) == 0 && ok;
    }
    say("styx-engine: nonce-log blocks=%llu%s\n", n, n > kept ? " (over capacity)" : "");
    return ok && n == kept;
}

} // namespace styx::testhooks

namespace styx::os {

bool fault_point(char const* call) noexcept
{
    using styx::testhooks::armed;
    u64 const n = styx::testhooks::calls.fetch_add(1, std::memory_order_relaxed) + 1;
    if (n != armed.fail_call) {
        return false;
    }
    styx::testhooks::say("styx-engine: fault: failing call %llu (%s)\n", n, call);
    return true;
}

} // namespace styx::os

namespace styx::engine {

void worker_fault_point(u32 worker) noexcept
{
    using styx::testhooks::armed;
    if (!armed.wedge_worker || *armed.wedge_worker != worker) {
        return;
    }
    i64 const now = os::boottime_now().ns;
    i64 first = 0;
    if (styx::testhooks::first_wakeup_ns.compare_exchange_strong(first, now)) {
        first = now;
    }
    if (now - first < armed.wedge_after_ns) {
        return;
    }
    if (armed.wedge_for_ns > 0) {
        if (styx::testhooks::stalled.exchange(true, std::memory_order_relaxed)) {
            return; // once
        }
        styx::testhooks::say("styx-engine: fault: stalling worker %llu%s\n", worker, "");
        timespec const pause{.tv_sec = armed.wedge_for_ns / 1'000'000'000,
                             .tv_nsec = armed.wedge_for_ns % 1'000'000'000};
        timespec left{};
        timespec want = pause;
        while (::nanosleep(&want, &left) != 0) {
            want = left; // EINTR: sleep the rest
        }
        styx::testhooks::say("styx-engine: fault: worker %llu resumes%s\n", worker, "");
        return;
    }
    styx::testhooks::say("styx-engine: fault: wedging worker %llu%s\n", worker, "");
    for (;;) { // never returns: the heartbeat stops, work piles up
        constexpr timespec second{.tv_sec = 1, .tv_nsec = 0};
        (void)::nanosleep(&second, nullptr);
    }
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): declared in inject.hpp
void steal_fault_point(u32 owner, u32 peer) noexcept
{
    using styx::testhooks::armed;
    if (!armed.stall_peer || *armed.stall_peer != peer) {
        return;
    }
    constexpr i64 every_ns = 100'000'000;
    i64 const now = os::boottime_now().ns;
    i64 last = styx::testhooks::last_stall_ns.load(std::memory_order_relaxed);
    if (now - last < every_ns ||
        !styx::testhooks::last_stall_ns.compare_exchange_strong(last, now)) {
        return;
    }
    styx::testhooks::say("styx-engine: fault: stalling a job of owner %llu%s\n", owner, "");
    timespec want{.tv_sec = armed.stall_ns / 1'000'000'000,
                  .tv_nsec = armed.stall_ns % 1'000'000'000};
    timespec left{};
    while (::nanosleep(&want, &left) != 0) {
        want = left;
    }
}

void nonce_fault_point(u32 index, u64 first, u32 count) noexcept
{
    using styx::testhooks::nonces;
    if (nonces.empty()) {
        return;
    }
    usize const i = styx::testhooks::nonce_n.fetch_add(1, std::memory_order_acq_rel);
    if (i < styx::testhooks::nonce_capacity) {
        nonces[i] = styx::testhooks::NonceBlock{.index = index, .count = count, .first = first};
    }
}

// The program injects nothing at the handshake thread's steps; the driver
// tests do (tests/engine/epoch_cancel_test.cpp).
void handshake_fault_point(HandshakeStep /*step*/, u32 /*peer*/, u32 /*epoch*/) noexcept {}

} // namespace styx::engine
