#pragma once

// Feature 3 §6.2: the wake-bit protocol, both sides, in one place so the
// TSan test (tests/engine/wake_test.cpp) runs the code the engine runs.
//
// Control asks to hear about the next activity edge of a peer by setting a
// bit; the first worker that moves the matching tick field afterwards takes
// the bit and raises an Activity event. Both sides store their own variable
// and then load the other side's, so both use seq_cst read-modify-writes and
// loads (no std::atomic_thread_fence: the TSan preset rejects it, decision
// 0020). Every armed bit is resolved exactly once: by the worker's event, or
// by control's re-check when the edge had already passed.

#include "styx/core/types.hpp"
#include "styx/engine/shared.hpp"
#include "styx/lifecycle/automaton.hpp"

#include <atomic>
#include <utility>

namespace styx::engine {

// Worker side, on the "activity tick changed" path only. Stores `tick` into
// `field` if it changed; if control armed `bit`, takes it and calls
// `raise()`, which pushes the Activity event and returns false if the ring
// was full. Then the bit is given back, so the next tick change retries:
// unlike Feature 2's other rare events, an edge is not raised again by the
// next packet.
template <typename Raise>
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
inline void touch_activity(std::atomic<u32>& field, std::atomic<u8>& wake, u32 tick, u8 bit,
                           Raise&& raise) noexcept
{
    if (field.load(std::memory_order_relaxed) == tick) {
        return;
    }
    field.store(tick, std::memory_order_seq_cst);
    // A plain load first: no read-modify-write unless the bit is armed.
    if ((wake.load(std::memory_order_seq_cst) & bit) == 0 ||
        (wake.fetch_and(static_cast<u8>(~bit), std::memory_order_seq_cst) & bit) == 0) {
        return;
    }
    if (!std::forward<Raise>(raise)()) {
        wake.fetch_or(bit, std::memory_order_seq_cst);
    }
}

// Worker side: asks control for a handshake (Feature 2 §5.5, kept by Feature
// 3 §6). Sets the peer's `handshake_wanted` flag and calls `raise()`, which
// pushes the HandshakeWanted event and returns false if the ring was full;
// then the flag is cleared again, so the next packet retries. While the flag
// is set nothing is raised: control decides when it is cleared, and so how
// many events one attempt costs (decision 0036 B13).
template <typename Raise>
inline void want_handshake(std::atomic<u8>& flag, Raise&& raise) noexcept
{
    // A plain load first: no read-modify-write while the flag is set.
    if (flag.load(std::memory_order_relaxed) != 0 ||
        flag.exchange(1, std::memory_order_relaxed) != 0) {
        return;
    }
    if (!std::forward<Raise>(raise)()) {
        flag.store(0, std::memory_order_relaxed); // raised again by the next packet
    }
}

// The activity ticks an evaluation read (seq_cst), for arm_wake's re-check.
struct WakeSeen {
    u32 rx_any = 0;
    u32 rx_data = 0;
    u32 tx_data = 0;
    u32 tx_first = 0; // stored before tx_data: may be ahead of it
    [[nodiscard]] bool operator==(WakeSeen const&) const noexcept = default;
};

[[nodiscard]] inline WakeSeen read_wake_ticks(PeerActivity const& a) noexcept
{
    return WakeSeen{.rx_any = a.last_rx.load(std::memory_order_seq_cst),
                    .rx_data = a.last_data_rx.load(std::memory_order_seq_cst),
                    .tx_data = a.last_data_tx.load(std::memory_order_seq_cst),
                    .tx_first = a.tx_first_since_rx.load(std::memory_order_seq_cst)};
}

// Control side, for SetWake(bits): sets the bits, then re-reads the ticks
// the step used. A bit whose edge already passed is taken back; the
// returned bits are those control took and must evaluate now. A bit a
// worker took meanwhile is not returned: that worker's event reports it.
[[nodiscard]] inline u8 arm_wake(PeerActivity& a, u8 bits, WakeSeen const& seen) noexcept
{
    a.wake.fetch_or(bits, std::memory_order_seq_cst);
    u8 moved = 0;
    if ((bits & lifecycle::wake_rx) != 0 &&
        (a.last_rx.load(std::memory_order_seq_cst) != seen.rx_any ||
         a.last_data_rx.load(std::memory_order_seq_cst) != seen.rx_data)) {
        moved |= lifecycle::wake_rx;
    }
    if ((bits & lifecycle::wake_tx) != 0 &&
        a.last_data_tx.load(std::memory_order_seq_cst) != seen.tx_data) {
        moved |= lifecycle::wake_tx;
    }
    if (moved == 0) {
        return 0;
    }
    return static_cast<u8>(a.wake.fetch_and(static_cast<u8>(~moved), std::memory_order_seq_cst) &
                           moved);
}

} // namespace styx::engine
