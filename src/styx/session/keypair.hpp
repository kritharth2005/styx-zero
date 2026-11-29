#pragma once

// A keypair (feature 1 §4.1): one session's two transport keys and the
// per-direction state. Lives in the SessionTable's locked slab (§4.3), and
// is reclaimed through RCU: its key memory is zeroed in the RCU callback,
// never at retire time (invariant 6).

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/secret.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/replay.hpp"

#include <urcu/urcu-memb.h>

#include <atomic>
#include <type_traits>

namespace styx::session {

class SessionTable;
struct Keypair;

// The RCU callback receives only the rcu_head. Keypair is not standard-layout
// (it holds atomics and Secrets), so offsetof / caa_container_of on it is
// not portable C++. This node is standard-layout with the head first, so a
// pointer to the head is a pointer to the node, and the node carries the
// keypair's address.
struct KeypairRcu {
    rcu_head head{};
    Keypair* self = nullptr;

    [[nodiscard]] static KeypairRcu* from(rcu_head* h) noexcept
    {
        // Pointer-interconvertible: `head` is the first member of a
        // standard-layout struct ([basic.compound]).
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        return reinterpret_cast<KeypairRcu*>(h);
    }
};
static_assert(std::is_standard_layout_v<KeypairRcu>);

// The padding is deliberate: send_counter (written by every sender) and the
// receive state (written by the ordered stage) each get their own cache line,
// away from the keys that every packet reads.
struct Keypair { // NOLINT(clang-analyzer-optin.performance.Padding)
    // Immutable after install. Read by any thread.
    crypto::SecretKey32 send_key;
    crypto::SecretKey32 recv_key;
    u32 local_index = 0;  // peers send this in receiver_index
    u32 remote_index = 0; // we send this in receiver_index
    MonoTime created{};
    bool we_initiated = false;
    PeerId peer{};
    SessionTable* owner = nullptr;

    // Written once, by the thread that retires the keypair.
    KeypairRcu rcu{};

    // Written by any sending thread (§5: one fetch_add per batch).
    alignas(64) std::atomic<u64> send_counter{0};

    // Written only by the peer's ordered receive stage (§6.1 steps 7 and
    // 10); `replay` is also read by the pre-check on any thread.
    alignas(64) ReplayWindow replay;
    u64 recv_high = 0; // one past the greatest authenticated counter: max_counter_seen + 1
};

} // namespace styx::session
