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
#include <span>

namespace styx::engine {

inline constexpr usize rx_job_min = 32;    // J_min (§3, A6); a job closes at this size (0059)
inline constexpr usize rx_slots = 32;      // §5.1; 16 lost packets at W=4 (0059)
inline constexpr usize rx_waiting_max = 2; // T (§3): more jobs waiting rings a helper (0059)

// One packet of a job, written by stage 1 and only read after (0059).
struct RxItem {
    session::RxPacket rx;
};

struct RxJob {
    u32 count = 0;
    u64 failed = 0;      // stage 2: bit i set when packet i did not open
    bool stolen = false; // a helper ran it (for the owner's counters)
};
static_assert(rx_job_min <= 64, "RxJob::failed has a bit per packet");

struct RxPipe {
    InflightTable<RxJob, rx_slots> table;
    std::array<std::array<RxItem, rx_job_min>, rx_slots> items{};
    alignas(64) std::optional<WsDeque<u32>> deque; // of slot ids; created at startup
    // The owner is in, or about to enter, epoll_wait. Seq_cst with the
    // table's done flags, so a helper that finishes a job sees it and rings.
    // Its own line: the owner writes it every wakeup (0059).
    alignas(64) std::atomic<bool> sleeping{false};
    // Experiment 0064: a waker counted this worker as pulling and rang it.
    std::atomic<bool> pull_token{false};

    // The deque; startup creates it before any worker runs.
    [[nodiscard]] WsDeque<u32>& jobs() noexcept
    {
        STYX_ASSERT(deque.has_value());
        return *deque; // NOLINT(bugprone-unchecked-optional-access): asserted
    }
};

// Items of one slot, for reading or writing: the other core wrote or read
// their lines last, so fetch them together (0059).
inline void prefetch_items(std::span<RxItem const> items, bool write) noexcept
{
    // NOLINTNEXTLINE(*-reinterpret-cast): prefetch takes bytes
    auto const* bytes = reinterpret_cast<char const*>(items.data());
    for (usize off = 0; off < items.size_bytes(); off += 64) {
        if (write) {
            __builtin_prefetch(bytes + off, 1); // NOLINT(*-pointer-arithmetic)
        } else {
            __builtin_prefetch(bytes + off); // NOLINT(*-pointer-arithmetic)
        }
    }
}

// Stage 2 for slot `s`: opens every packet in place, then marks the slot
// done. Any worker, in an RcuReadLock; the owner's hold keeps the keypairs.
inline void run_rx_job(RxPipe& p, u32 s, bool stolen) noexcept
{
    RxJob& j = p.table.job(s);
    auto& items = p.items.at(s);
    prefetch_items(std::span<RxItem const>(items).first(j.count), false);
    u64 failed = 0;
    for (u32 i = 0; i < j.count; ++i) {
        failed |= session::SessionTable::open(items.at(i).rx) ? 0U : u64{1} << i;
    }
    j.failed = failed;
    j.stolen = stolen;
    p.table.complete(s);
}

} // namespace styx::engine
