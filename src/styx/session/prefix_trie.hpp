#pragma once

// Allowed IPs for all peers (Feature 5 §6.2): one path-compressed binary trie
// per address family, the structure of kernel WireGuard's allowedips.c.
// Readers are lock-free under RCU, bounded by the prefix length; the control
// thread alone writes, publishing nodes before linking them and freeing
// unlinked ones with call_rcu. A prefix inserted again moves to the new peer.

#include "styx/core/types.hpp"
#include "styx/proto/messages.hpp"
#include "styx/session/allowed_ips.hpp"
#include "styx/session/peer_id.hpp"

#include <urcu/urcu-memb.h>

#include <array>
#include <atomic>
#include <optional>
#include <span>
#include <type_traits>
#include <vector>

namespace styx::session {

class PrefixTrie {
public:
    PrefixTrie() = default;
    ~PrefixTrie();
    PrefixTrie(PrefixTrie const&) = delete;
    PrefixTrie& operator=(PrefixTrie const&) = delete;
    PrefixTrie(PrefixTrie&&) = delete;
    PrefixTrie& operator=(PrefixTrie&&) = delete;

    // --- control thread --------------------------------------------------------

    // Maps `prefix` to `peer`, moving it if another peer holds it. False only
    // when a node cannot be allocated; nothing changes then.
    [[nodiscard]] bool insert(IpPrefix const& prefix, PeerId peer) noexcept;
    // Unmaps `prefix`; false if it was not mapped.
    bool remove(IpPrefix const& prefix) noexcept;
    // Unmaps every prefix of `peer`; returns how many.
    usize remove_peer(PeerId peer);
    // Every prefix of `peer`, in no set order.
    [[nodiscard]] std::vector<IpPrefix> prefixes_of(PeerId peer) const;

    // --- any thread, inside an RcuReadLock --------------------------------------

    // Longest-prefix match of `addr` (4 or 16 bytes, network order).
    [[nodiscard]] std::optional<PeerId> lookup(proto::IpFamily family,
                                               std::span<u8 const> addr) const noexcept;

private:
    static constexpr u32 no_peer = ~u32{0};

    // Standard-layout with the head first, so the RCU callback can recover it.
    struct Node {
        rcu_head head{};
        std::array<std::atomic<Node*>, 2> child{};
        std::array<u64, 2> key{}; // bit 0 = top bit of key[0]; bits past cidr are zero
        std::atomic<u32> peer{no_peer};
        u8 cidr = 0;
    };
    static_assert(std::is_standard_layout_v<Node>);

    using Key = std::array<u64, 2>;
    [[nodiscard]] static Key key_of(std::span<u8 const> addr) noexcept;
    [[nodiscard]] std::atomic<Node*>& root(proto::IpFamily f) noexcept;
    [[nodiscard]] std::atomic<Node*> const& root(proto::IpFamily f) const noexcept;
    [[nodiscard]] static Node* new_node() noexcept;
    static void reclaim(rcu_head* h) noexcept;
    static void free_subtree(Node* n) noexcept;

    std::atomic<Node*> root4_{nullptr};
    std::atomic<Node*> root6_{nullptr};
};

} // namespace styx::session
