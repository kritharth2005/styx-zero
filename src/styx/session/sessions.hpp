#pragma once

// Keypairs, slots, sending and receiving (feature 1 §4, §5, §6).
//
// One SessionTable per local identity, shared by the handshake thread (which
// installs keypairs) and the data path (which encrypts, decrypts and commits).
//
// Slots (§4.1, §4.2). A peer's previous, current and next keypairs are one
// 64-bit word: three 21-bit slab slot numbers. Every transition (install,
// promotion, retirement) is a single compare-and-swap of that word, so a
// reader never sees a half-done transition and no transition takes a lock.
// The handshake thread and the peer's ordered receive stage can both change
// slots: the handshake thread installs, the receive stage promotes. With a
// CAS on one word, neither waits for the other (invariant 10). Whoever's CAS
// takes a keypair out of the word retires it: removes it from the index
// table, then defers its free with call_rcu (§4.3).
//
// Allowed IPs (Feature 5 §6.2): one PrefixTrie for all peers, written by the
// control thread, read lock-free by the data path for routing and step 12.
//
// Threads: install, retire_all from the handshake or control thread;
// set_allowed_ips and remove_allowed_ips from the control thread; encrypt from any registered
// thread; decrypt from any registered thread; commit only from the peer's ordered receive stage.
// Every data-path call runs inside an RcuReadLock (rcu.hpp).

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/locked_memory.hpp"
#include "styx/crypto/secret_slab.hpp"
#include "styx/proto/constants.hpp"
#include "styx/proto/messages.hpp"
#include "styx/session/allowed_ips.hpp"
#include "styx/session/index_table.hpp"
#include "styx/session/keypair.hpp"
#include "styx/session/memlock.hpp"
#include "styx/session/noise.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/prefix_trie.hpp"

#include <algorithm>
#include <atomic>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace styx::session {

// §5: one outgoing packet. The caller puts the inner packet at
// buffer[16, 16 + inner_len) and leaves 16 bytes of headroom for the header
// and 16 + 15 bytes of tailroom for the tag and the padding (§5);
// SessionTable::tx_buffer_size gives the minimum size. On success the
// datagram is buffer[0, wire_len).
struct TxPacket {
    std::span<u8> buffer;
    u32 inner_len = 0;
    u32 wire_len = 0; // out
};

enum class SendStatus : u8 {
    ok,
    no_usable_keypair, // §5: queue the packet and ask for a handshake
};

struct SendResult {
    SendStatus status = SendStatus::no_usable_keypair;
    bool rekey_wanted = false; // §5: past REKEY_AFTER_MESSAGES, or ours and > 120 s old
};

// encrypt() in two parts (Feature 5 §5.2): a counter block reserved by the
// sending worker, then sealed by any thread while the keypair lives (RCU).
struct TxBlock {
    Keypair* keypair = nullptr; // null: no keypair can send (§5)
    u64 first = 0;              // the block's first counter
    bool at_limit = false;      // refused: the block would reach REJECT_AFTER_MESSAGES
    bool rekey_wanted = false;
};

// §6.1 drops. Dropping a bad packet is a normal result, not an error.
enum class RxDrop : u8 {
    malformed,        // step 2: not a data message
    unknown_index,    // step 3
    expired,          // step 4: the keypair is ≥ 180 s old
    replay,           // step 5 or 7
    auth_failed,      // step 6
    bad_inner_packet, // §1.5: not IPv4/IPv6, or its length is inconsistent
    not_allowed,      // step 12: inner source outside the peer's allowed IPs
};

// The result of decrypt() (steps 2 to 6), for commit(). Points into the
// datagram buffer and at the keypair: valid within the same RCU read-side
// section and while the buffer is unchanged.
struct RxPacket {
    Keypair* keypair = nullptr;
    u64 counter = 0;
    std::span<u8> plaintext; // decrypted in place, padding included
};

enum class CommitKind : u8 {
    drop,      // see `reason`
    keepalive, // step 11: authenticated, nothing to deliver
    deliver,   // step 13: `packet` goes to the TUN device
    control,   // Feature 6 §5: `packet` is the plaintext of a message between Styx peers
};

struct CommitResult {
    CommitKind kind = CommitKind::drop;
    RxDrop reason = RxDrop::malformed; // when kind == drop
    PeerId peer{};
    // Step 9: the packet authenticated and passed the replay check (true for
    // keepalives and for step-12 drops too); for the timers of a later feature.
    bool authenticated = false;
    bool promoted = false;           // step 8: its keypair moved from next to current
    bool endpoint_candidate = false; // step 10: the new highest counter; roam to its source
    bool rekey_wanted = false;       // we initiated it and it is > 165 s old (§7)
    std::span<u8 const> packet;      // step 13: the inner packet without padding
};

struct SessionConfig {
    usize max_peers = 0;
    // Keypair slab slots; 0 means the default for max_peers (keypair_slots_for).
    usize keypair_slots = 0;
};

class SessionTable {
public:
    // §4.3: the slab is sized here, once. Fails (never falls back to
    // unlocked memory) when it cannot be locked; MemlockError::describe says
    // why and names the engine's whole startup budget. `indices` must
    // outlive the table and have room for indices_needed(max_peers).
    [[nodiscard]] static std::expected<std::unique_ptr<SessionTable>, MemlockError>
    create(SessionConfig config, IndexTable& indices);

    // The bytes create() locks for a slab of `keypair_slots` (page-rounded).
    [[nodiscard]] static usize locked_bytes(usize keypair_slots) noexcept;

    // Index-table entries per peer: previous, current and next keypairs, a
    // pending initiation, and a new response before the next it replaces is
    // retired (decision 0015).
    static constexpr usize indices_per_peer = 5;
    [[nodiscard]] static constexpr usize indices_needed(usize max_peers) noexcept
    {
        return indices_per_peer * max_peers;
    }
    // Default slab size: three slots in use per peer, one per peer for a
    // keypair retired by a rekey and waiting out its grace period, and
    // headroom that scales with the peer count for peers that rekey twice in
    // one grace period, as in a mass reconnect (owner decision 2026-11-30,
    // decision 0015 "Retirement headroom").
    [[nodiscard]] static constexpr usize retirement_headroom(usize max_peers) noexcept
    {
        return std::max<usize>(16, max_peers / 8);
    }
    [[nodiscard]] static constexpr usize keypair_slots_for(usize max_peers) noexcept
    {
        return (4 * max_peers) + retirement_headroom(max_peers);
    }
    [[nodiscard]] static constexpr usize tx_buffer_size(usize inner_len) noexcept
    {
        return proto::data_header_size + inner_len + (proto::padding_multiple - 1) +
               crypto_tag_size;
    }

    ~SessionTable();
    SessionTable(SessionTable const&) = delete;
    SessionTable& operator=(SessionTable const&) = delete;
    SessionTable(SessionTable&&) = delete;
    SessionTable& operator=(SessionTable&&) = delete;

    // Control thread: the peer's prefixes become exactly `prefixes`; one
    // another peer holds moves (§6.2). False if out of memory: the peer then
    // holds a subset, so the caller removes the peer.
    [[nodiscard]] bool set_allowed_ips(PeerId peer, std::span<IpPrefix const> prefixes);
    // Control thread: unmaps every prefix of `peer` (§6.3 removal).
    void remove_allowed_ips(PeerId peer);

    // §6.2 send lookup: the peer whose allowed IPs best match `destination`.
    // Any thread, in an RcuReadLock.
    [[nodiscard]] std::optional<PeerId> route(proto::IpFamily family,
                                              std::span<u8 const> destination) const noexcept
    {
        return allowed_.lookup(family, destination);
    }

    // §4.2 "handshake completes": takes the session's keys into a new
    // keypair and binds `session.local_index` (which the caller allocated)
    // to it in the index table. The initiator's keypair becomes current (the
    // old previous is retired); the responder's goes to next (an older next
    // is retired). nullptr when the slab is full: nothing changes, and the
    // index stays the caller's.
    [[nodiscard]] Keypair* install(PeerId peer, Session&& session, MonoTime now) noexcept;

    // §4.2 "540 s with no new handshake": retire every slot.
    void retire_all(PeerId peer) noexcept;

    // Returns once every keypair this table retired so far has been
    // reclaimed (its keys zeroed and its slot freed), with those accesses
    // ordered before the caller's. Not from inside a read-side section or
    // an RCU callback. The destructor calls it.
    void wait_until_reclaimed() noexcept;

    // §5. In an RcuReadLock.
    [[nodiscard]] SendResult encrypt(PeerId peer, std::span<TxPacket> packets, u32 mtu,
                                     MonoTime now) noexcept;
    // encrypt() in two parts: `n` counters for `peer`, then the packets sealed
    // with them in order, from any thread in an RcuReadLock the keypair outlives.
    [[nodiscard]] TxBlock reserve(PeerId peer, u64 n, MonoTime now) noexcept;
    static void seal(TxBlock const& block, std::span<TxPacket> packets, u32 mtu) noexcept;

    // §6.1 steps 2 to 6, any thread. In an RcuReadLock.
    [[nodiscard]] std::expected<RxPacket, RxDrop> decrypt(std::span<u8> datagram,
                                                          MonoTime now) noexcept;
    // decrypt() in two parts (Feature 5 §2): steps 2 to 5, then step 6. prepare's
    // plaintext is still ciphertext; open() decrypts it in place, from any thread
    // in an RcuReadLock that the keypair outlives. False: auth failed, unchanged.
    [[nodiscard]] std::expected<RxPacket, RxDrop> prepare(std::span<u8> datagram,
                                                          MonoTime now) noexcept;
    [[nodiscard]] static bool open(RxPacket const& packet) noexcept;

    // §6.1 steps 7 to 13, the peer's ordered receive stage. In the same
    // RcuReadLock as the decrypt() that produced `packet`.
    [[nodiscard]] CommitResult commit(RxPacket const& packet, MonoTime now) noexcept;

    // The keypair a keypair-kind index-table entry refers to.
    [[nodiscard]] Keypair* keypair_at(u32 slab_slot) const noexcept { return slab_.at(slab_slot); }

    // Inspection (tests, observability). The pointers are valid like an
    // RxPacket's.
    struct Slots {
        Keypair* previous = nullptr;
        Keypair* current = nullptr;
        Keypair* next = nullptr;
    };
    [[nodiscard]] Slots slots(PeerId peer) const noexcept;
    [[nodiscard]] usize keypairs_in_use() const noexcept { return slab_.in_use(); }
    [[nodiscard]] usize keypair_capacity() const noexcept { return slab_.capacity(); }
    [[nodiscard]] usize max_peers() const noexcept { return peers_.size(); }

private:
    static constexpr usize crypto_tag_size = 16;

    // Slot word: previous | current << 21 | next << 42, each a slab slot or
    // `empty`.
    static constexpr u32 slot_bits = 21;
    static constexpr u64 empty = (u64{1} << slot_bits) - 1;
    static constexpr u64 empty_word = empty | (empty << slot_bits) | (empty << (2 * slot_bits));

    struct alignas(64) PeerState {
        // Written by the handshake thread (install) and the peer's ordered
        // stage (promotion), always by CAS.
        std::atomic<u64> slots{empty_word};
    };

    SessionTable(crypto::ObjectSlab<Keypair> slab, IndexTable& indices, usize max_peers);

    [[nodiscard]] Keypair* keypair_of(u64 slot) const noexcept
    {
        return slot == empty ? nullptr : slab_.at(static_cast<u32>(slot));
    }
    void retire(Keypair* k) noexcept;
    bool promote(Keypair* k) noexcept;
    static void reclaim(rcu_head* head) noexcept;

    crypto::ObjectSlab<Keypair> slab_;
    IndexTable* indices_;          // not owned
    std::vector<PeerState> peers_; // sized once
    PrefixTrie allowed_;           // §6.2: every peer's allowed IPs
    // Keypairs ever retired (by any thread that retires: handshake, ordered
    // receive stage, control) and reclaimed (by the RCU callback thread).
    // Only the destructor reads them; see ~SessionTable.
    std::atomic<u64> retired_{0};
    std::atomic<u64> reclaimed_{0};
};

} // namespace styx::session
