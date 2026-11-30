#pragma once

// The engine's locked-memory budget at startup (feature 1 §4.3, decision
// 0015 "Engine secrets in locked memory").
//
// Two owners lock memory once, at startup, sized from the configured peer
// count: the SessionTable (the keypair slab) and the HandshakeEngine (its
// own secrets and every peer's). Each fails without falling back to
// unlocked memory, and its error carries the whole budget, so the message
// names the RLIMIT_MEMLOCK the engine needs in one step, whichever region
// failed first.

#include "styx/core/types.hpp"
#include "styx/crypto/locked_memory.hpp"

#include <span>

namespace styx::session {

struct MemlockBudget {
    usize max_peers = 0;
    usize keypair_slab = 0;      // SessionTable, page-rounded
    usize handshake_secrets = 0; // HandshakeEngine, page-rounded

    [[nodiscard]] usize total() const noexcept { return keypair_slab + handshake_secrets; }
};

// The bytes the engine locks for `max_peers` peers. `keypair_slots` 0 means
// SessionTable's default for max_peers.
[[nodiscard]] MemlockBudget memlock_budget(usize max_peers, usize keypair_slots = 0) noexcept;

struct MemlockError {
    crypto::LockedMemoryError cause;
    MemlockBudget budget;

    // A one-line description for the startup log, for example "mlock of
    // 655360 bytes failed (ENOMEM 12): RLIMIT_MEMLOCK is 8388608 bytes,
    // 7925760 already locked; for 1500 peers the engine locks 8581120 bytes
    // at startup (keypair slab 7925760, handshake secrets 655360): raise
    // RLIMIT_MEMLOCK to at least 8581120 bytes (LimitMEMLOCK= under systemd)
    // or grant CAP_IPC_LOCK". Writes at most out.size() - 1 characters plus a
    // NUL; returns the length written.
    [[nodiscard]] usize describe(std::span<char> out) const noexcept;
};

} // namespace styx::session
