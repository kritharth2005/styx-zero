#pragma once

// The receive pipeline's state that a worker shares with its helpers
// (Feature 5 §2 to §5). The owner fills a slot's packets in stage 1; whoever
// takes the slot from the deque opens them (stage 2) and marks it done; the
// owner retires done slots in per-peer order and commits (stage 3).

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"
#include "styx/engine/inflight_table.hpp"
#include "styx/engine/ws_deque.hpp"
#include "styx/session/sessions.hpp"

#include <array>
#include <atomic>
#include <optional>

namespace styx::engine {

inline constexpr usize rx_job_min = 16;    // J_min (§3, A6); a job closes at this size
inline constexpr usize rx_slots = 16;      // §5.1
inline constexpr usize rx_waiting_max = 1; // T (§3): more jobs waiting rings a helper

// One packet of a job: stage 1 writes `rx`, stage 2 writes `ok`.
struct RxItem {
    session::RxPacket rx;
    bool ok = false;
};

struct RxJob {
    u32 count = 0;
    bool stolen = false; // a helper ran it (for the owner's counters)
};

struct RxPipe {
    InflightTable<RxJob, rx_slots> table;
    std::array<std::array<RxItem, rx_job_min>, rx_slots> items{};
    std::optional<WsDeque<u32>> deque; // of slot ids; created at startup
    // The owner is in, or about to enter, epoll_wait. Seq_cst with the
    // table's done flags, so a helper that finishes a job sees it and rings.
    std::atomic<bool> sleeping{false};

    // The deque; startup creates it before any worker runs.
    [[nodiscard]] WsDeque<u32>& jobs() noexcept
    {
        STYX_ASSERT(deque.has_value());
        return *deque; // NOLINT(bugprone-unchecked-optional-access): asserted
    }
};

// Stage 2 for slot `s`: opens every packet in place, then marks the slot
// done. Any worker, in an RcuReadLock; the owner's hold keeps the keypairs.
inline void run_rx_job(RxPipe& p, u32 s, bool stolen) noexcept
{
    RxJob& j = p.table.job(s);
    auto& items = p.items.at(s);
    for (u32 i = 0; i < j.count; ++i) {
        RxItem& it = items.at(i);
        it.ok = session::SessionTable::open(it.rx);
    }
    j.stolen = stolen;
    p.table.complete(s);
}

} // namespace styx::engine
