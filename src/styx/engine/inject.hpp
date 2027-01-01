#pragma once

// The engine's fault points (feature 2 §12 M4; decision 0025). The worker
// loop calls worker_fault_point once per wakeup, so a test can wedge a
// worker and watch the liveness check (§8.3) abort the process. The
// handshake thread calls handshake_fault_point at each step of its work
// (feature 3 §11.2), so a test can disable a peer at that point and check
// that nothing is then done for its old epoch. They exist only in the
// fault-point build that tests/engine-testhooks/ compiles from these
// sources with STYX_FAULT_POINTS=1; in every other build, release
// included, neither the calls nor the symbols exist (see
// styx/os/inject.hpp).

#include "styx/core/types.hpp"

#include <span>

namespace styx::engine {

// The handshake thread's steps, in the order one handshake meets them.
enum class HandshakeStep : u8 {
    request_taken,    // a request from control popped, before it is acted on
    initiation_built, // message 1 built, before the epoch re-check
    initiation_sent,  // re-checked, about to be sent
    job_taken,        // a message from a worker, before the engine sees it
    install_check,    // a handshake consumed, before the install gate decides
    result_ready,     // a result about to be reported to control
};

// For a step that has no peer yet.
inline constexpr u32 no_peer = ~u32{0};

#if STYX_FAULT_POINTS
// Defined by the test program that links the fault-point build. May block
// forever.
void worker_fault_point(u32 worker) noexcept;
// `epoch` is the one the step acts under (the request's, the initiation's,
// the result's), or 0 where there is none.
void handshake_fault_point(HandshakeStep step, u32 peer, u32 epoch) noexcept;
// Feature 5 §4: StealAlways (J_min = 1, T = 0). Set before the workers start.
extern bool steal_always; // NOLINT(*-avoid-non-const-global-variables): test switch
// Feature 5 §11.3: a helper is about to run `peer`'s job, stolen from `owner`. May sleep.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): an owner and a peer
void steal_fault_point(u32 owner, u32 peer) noexcept;
// Feature 5 §11.2: `count` packets sealed under keypair `index` from counter `first`.
void nonce_fault_point(u32 index, u64 first, u32 count) noexcept;
// Feature 5 §6.3: every this many seconds control removes the last configured
// peer, or adds it back (0 off). Set before the threads start.
extern u32 churn_every_s; // NOLINT(*-avoid-non-const-global-variables): test switch
extern u32 churn_count;   // NOLINT(*-avoid-non-const-global-variables): then it stops
// Feature 6 check C6: every this many seconds, a §5 hello to each peer (0 off).
extern u32 hello_every_s; // NOLINT(*-avoid-non-const-global-variables): test switch
// Feature 6 M2: a fixed, settled E for every peer instead of HIGH (0 off).
extern u32 fixed_path; // NOLINT(*-avoid-non-const-global-variables): test switch
// Feature 6 M4: §6's raise interval in seconds instead of 600 (0 off).
extern u32 pmtu_raise_s; // NOLINT(*-avoid-non-const-global-variables): test switch
// Feature 3 §8.1: SIGHUP raises PathChanged for every peer.
extern bool path_change_on_hup; // NOLINT(*-avoid-non-const-global-variables): test switch
// Feature 5 §11.2 (0060): one packet written to the TUN, in pieces (one GSO write).
void tun_fault_point(std::span<std::span<u8 const> const> pieces) noexcept;
#endif

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
inline void at_handshake_step([[maybe_unused]] HandshakeStep step, [[maybe_unused]] u32 peer,
                              [[maybe_unused]] u32 epoch) noexcept
{
#if STYX_FAULT_POINTS
    handshake_fault_point(step, peer, epoch);
#endif
}

} // namespace styx::engine
