#pragma once

// The send pipeline's state that a worker shares with its helpers (Feature 5
// §2, §5.2). Stage 1 reserves a counter block and fills a slot's packets;
// whoever takes the slot seals them in place (stage 2); the owner retires done
// slots in per-peer order and queues their datagrams (stage 3).

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"
#include "styx/engine/inflight_table.hpp"
#include "styx/engine/inject.hpp" // IWYU pragma: keep (empty unless STYX_FAULT_POINTS)
#include "styx/engine/ws_deque.hpp"
#include "styx/session/sessions.hpp"

#include <array>
#include <optional>
#include <span>

namespace styx::engine {

inline constexpr usize tx_job_max = 64; // a GSO message's segments, or a batch of singles
inline constexpr usize tx_slots = 32;   // as on receive (0059)

struct TxJob {
    session::TxBlock block; // §5.2: reserved in stage 1
    u32 peer = 0;
    u32 count = 0;
    u32 mtu = 0;
    bool gso = false;    // one UDP_SEGMENT message in one buffer, else one datagram per buffer
    bool stolen = false; // a helper ran it (for the owner's counters)
};

struct TxPipe {
    InflightTable<TxJob, tx_slots> table;
    std::array<std::array<session::TxPacket, tx_job_max>, tx_slots> packets{};
    alignas(64) std::optional<WsDeque<u32>> deque; // of slot ids; created at startup

    // The deque; startup creates it before any worker runs.
    [[nodiscard]] WsDeque<u32>& jobs() noexcept
    {
        STYX_ASSERT(deque.has_value());
        return *deque; // NOLINT(bugprone-unchecked-optional-access): asserted
    }
};

// Stage 2 of a send, inline or in a job: the packets sealed with the block's
// counters, in order (§5.2). In an RcuReadLock the keypair outlives.
inline void seal_block(session::TxBlock const& block, std::span<session::TxPacket> packets,
                       u32 mtu) noexcept
{
    session::SessionTable::seal(block, packets, mtu);
#if STYX_FAULT_POINTS
    nonce_fault_point(block.keypair->local_index, block.first, static_cast<u32>(packets.size()));
#endif
}

// Stage 2 for slot `s`, then the slot is done. Any worker, in an RcuReadLock;
// the owner's hold keeps the keypair.
inline void run_tx_job(TxPipe& p, u32 s, bool stolen) noexcept
{
    TxJob& j = p.table.job(s);
    seal_block(j.block, std::span(p.packets.at(s)).first(j.count), j.mtu);
    j.stolen = stolen;
    p.table.complete(s);
}

} // namespace styx::engine
