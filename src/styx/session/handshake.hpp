#pragma once

// The handshake engine: the responder pipeline (feature 1 §3), the
// initiator's side of the handshake, and cookie replies. One per local
// identity, owned by the handshake thread (§6.1 routes handshake messages to
// their own queue and thread; invariant 5).
//
// Local indices come from the IndexTable (§4.1, decision 0015). An index
// the engine allocates is bound to the peer's handshake (Kind::handshake):
// its own initiation's sender index while pending, and the sender index of
// each response it sends. A completed handshake installs its keypair in the
// SessionTable (§3 step 10, §4.2), which rebinds the index to the keypair.
//
// The handshake thread must be registered with RCU (rcu.hpp): installing
// retires displaced keypairs through call_rcu.
//
// Secrets (§4.3, decision 0015 "Engine secrets in locked memory"): the static
// private key, the cookie secret, every peer's PSK, precomputed static-static
// DH, pending initiation (its ephemeral, chaining key and hash) and stored
// cookie, and the working state of the handshake being computed, all live
// in memory that is mlocked and excluded from core dumps, sized once by
// create() from the session table's peer count.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/locked_array.hpp"
#include "styx/crypto/secret.hpp"
#include "styx/crypto/x25519.hpp"
#include "styx/proto/constants.hpp"
#include "styx/session/cookie.hpp"
#include "styx/session/index_table.hpp"
#include "styx/session/memlock.hpp"
#include "styx/session/noise.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/random.hpp"
#include "styx/session/rate_limiter.hpp"
#include "styx/session/sessions.hpp"
#include "styx/session/tai64n.hpp"

#include <array>
#include <expected>
#include <optional>
#include <span>
#include <vector>

namespace styx::session {

enum class DropReason : u8 {
    malformed,         // §3 step 1: wrong length or header
    bad_mac1,          // step 2
    rate_limited,      // step 4
    decryption_failed, // steps 5 and 7, or message 2
    all_zero_dh,       // a DH was all zero
    unknown_peer,      // step 6
    stale_timestamp,   // step 8: not newer than the greatest accepted
    flood,             // step 9: within 20 ms of the last accepted
    unknown_index,     // no pending handshake for receiver_index
    no_index,          // step 10: the index table is full (§4.3: fail cleanly)
    no_keypair,        // step 10: the keypair slab is full (§4.3: fail cleanly)
    refused,           // the install gate said no (feature 3 §6.4); `peer` is set
};

struct Outcome {
    enum class Kind : u8 {
        drop,
        send_cookie_reply,   // send `cookie_reply` to the source, drop the message
        send_response,       // send `response`; `keypair` was installed in next (responder)
        session_established, // `keypair` was installed in current (initiator)
        cookie_stored,       // a cookie reply was accepted
    };

    Kind kind = Kind::drop;
    DropReason reason = DropReason::malformed; // when kind == drop
    PeerId peer{};
    std::array<u8, proto::response_size> response{};
    std::array<u8, proto::cookie_reply_size> cookie_reply{};
    // The installed keypair. On the handshake thread it stays valid until the
    // engine next changes this peer's slots; elsewhere, inside an RcuReadLock.
    Keypair* keypair = nullptr;
    // §4.2: the initiator should send a keepalive at once if it has no data,
    // so the responder can confirm the keypair. The decision is the caller's.
    bool needs_confirmation = false;
};

// Which local indices a peer's handshakes (and so its keypairs) may use
// (feature 2 §3.3: the engine accepts an index only if its low byte steers
// the peer's data to the peer's owner worker). No function: any index.
struct IndexPolicy {
    bool (*accepts)(void const* ctx, PeerId peer, u32 index) noexcept = nullptr;
    void const* ctx = nullptr; // not owned; outlives the engine
};

// Whether a completed handshake may install its keypair (feature 3 §6.4):
// the engine's handshake thread refuses initiations from a disabled peer,
// and a response to an initiation cancelled by a newer epoch. Asked after
// the message is authenticated and fresh, before anything is drawn,
// allocated, installed or sent. `initiator`: the message is a response to
// our initiation. On refusal the message is dropped with `refused`; a
// response's pending handshake is consumed (its index released, its keys
// wiped). No function: every install is allowed.
struct InstallGate {
    bool (*allows)(void const* ctx, PeerId peer, bool initiator) noexcept = nullptr;
    void const* ctx = nullptr; // not owned; outlives the engine
};

struct HandshakeConfig {
    RateLimiterConfig rate_limit{};
    IndexPolicy index_policy{};
    InstallGate install_gate{};
};

class HandshakeEngine {
public:
    // Locks the engine's secrets for sessions.max_peers() peers. Fails, never
    // falling back to unlocked memory, when they cannot be locked;
    // MemlockError::describe says why and names the whole startup budget.
    // `rng`, `indices` and `sessions` are not owned and must outlive the
    // engine. PeerIds are positions in `sessions`.
    [[nodiscard]] static std::expected<HandshakeEngine, MemlockError>
    create(StaticIdentity identity, HandshakeConfig config, RandomSource& rng, IndexTable& indices,
           SessionTable& sessions);

    // The bytes create() locks for `max_peers` peers (page-rounded).
    [[nodiscard]] static usize locked_bytes(usize max_peers) noexcept;

    ~HandshakeEngine() = default;
    HandshakeEngine(HandshakeEngine const&) = delete;
    HandshakeEngine& operator=(HandshakeEngine const&) = delete;
    // Moving keeps every secret where it is: only the mappings change hands.
    HandshakeEngine(HandshakeEngine&&) noexcept = default;
    HandshakeEngine& operator=(HandshakeEngine&&) noexcept = default;

    [[nodiscard]] crypto::X25519PublicKey const& public_key() const noexcept;

    // Adds a peer. Fails if its key gives an all-zero DH (a low-order key).
    // At most sessions.max_peers() peers (asserted: the caller's contract).
    [[nodiscard]] std::expected<PeerId, HandshakeError>
    add_peer(crypto::X25519PublicKey const& remote_static, std::span<u8 const, 32> psk);

    // Feature 5 §6.3, run-time peers in two steps. stage_peer (control thread,
    // `slot` absent) puts the key and PSK in locked memory; add_staged (this
    // engine's thread, after a release-acquire handoff) adds the peer at
    // `slot` and wipes the staging. Fails if the key is low-order or held.
    void stage_peer(PeerId slot, crypto::X25519PublicKey const& remote_static,
                    std::span<u8 const, 32> psk) noexcept;
    [[nodiscard]] std::expected<void, HandshakeError> add_staged(PeerId slot) noexcept;
    // Removes the peer at `slot`: its pending initiation is destroyed and its
    // per-peer secrets wiped. Its keypairs are the SessionTable's (retire_all).
    void remove_peer(PeerId slot) noexcept;
    [[nodiscard]] bool present(PeerId slot) const noexcept
    {
        auto const i = static_cast<usize>(slot);
        return i < peers_.size() && peers_[i].present;
    }

    // Initiator: message 1 to `peer`, mac1 and mac2 included. Replaces any
    // pending handshake with that peer. Fails with no_index when the index
    // table is full.
    [[nodiscard]] std::expected<std::array<u8, proto::initiation_size>, HandshakeError>
    create_initiation(PeerId peer_id, MonoTime now, WallTime wall) noexcept;

    // Destroys the peer's pending initiation, if any: its index is released
    // and its secrets wiped, so a response to it finds nothing (feature 3
    // §6.4, ZeroKeys{pending}). True if there was one.
    bool cancel_pending(PeerId peer_id) noexcept;

    // Responder pipeline (§3) for a datagram classified as type 1.
    [[nodiscard]] Outcome on_initiation(std::span<u8 const> datagram, SourceAddress const& src,
                                        bool under_load, MonoTime now) noexcept;

    // Initiator: §3 steps 1 to 3 on message 2, then the pending handshake.
    [[nodiscard]] Outcome on_response(std::span<u8 const> datagram, SourceAddress const& src,
                                      bool under_load, MonoTime now) noexcept;

    // A cookie reply to a message we sent (an initiation or a response).
    [[nodiscard]] Outcome on_cookie_reply(std::span<u8 const> datagram, MonoTime now) noexcept;

    [[nodiscard]] TimestampSource& timestamps(PeerId peer) noexcept;

    // Diagnostics, for tests and observability.
    [[nodiscard]] u64 dh_operations() const noexcept { return secrets().scratch.dh_operations; }
    [[nodiscard]] bool scratch_wiped() const noexcept;

    // Where each secret lives, for the test that checks it is in locked
    // memory. Not for any other use.
    struct SecretLocations {
        std::span<u8 const> static_private;
        std::span<u8 const> cookie_secret;
        std::span<u8 const> psk;
        std::span<u8 const> static_static;
        std::span<u8 const> pending_ephemeral;
        std::span<u8 const> stored_cookie;
        std::span<u8 const> responder_ephemeral; // the working state's
        std::span<u8 const> session_keys;        // the working state's send key
    };
    [[nodiscard]] SecretLocations secret_locations(PeerId peer) const noexcept;

private:
    // Engine-wide secrets, and the working state of the one handshake the
    // handshake thread computes at a time (wiped on every return from a
    // pipeline call). One of them, in locked memory.
    struct Secrets {
        StaticIdentity identity;
        CookieChecker checker;         // holds the cookie secret R (§2.4)
        Scratch scratch;               // Noise temporaries and the responder's E_r
        ResponderState responder;      // a consumed message 1
        Session session;               // a completed handshake's keys, until installed
        crypto::SecretKey32 ephemeral; // the initiator's E_i, until copied into `pending`

        explicit Secrets(StaticIdentity&& id) noexcept
            : identity(std::move(id))
            , checker(identity.public_key)
        {
        }
        void wipe_work() noexcept;
    };

    // A run-time peer's key and PSK between stage_peer and add_staged.
    struct PeerSetup {
        crypto::X25519PublicKey remote_static{};
        crypto::SecretKey32 psk;
    };

    // One per peer, in locked memory.
    struct PeerSecrets {
        PeerKeys keys;           // PSK and the precomputed static-static DH
        CookieGenerator cookies; // its stored cookie keys mac2 (§2.4)
        InitiatorState pending;  // our initiation, if active

        explicit PeerSecrets(crypto::X25519PublicKey const& remote) noexcept
            : cookies(remote)
        {
        }
    };

    // The rest of a peer's handshake state: not secret, in ordinary memory.
    struct Peer {
        PeerSecrets* secrets = nullptr; // in peer_secrets_, whose elements never move
        TimestampSource timestamps;     // §2.3
        Tai64n greatest_timestamp{};    // §3 step 8
        bool has_timestamp = false;
        MonoTime last_initiation{}; // §3 step 9
        bool has_last_initiation = false;
        u32 last_response_index = 0; // to match a cookie reply to our response
        bool has_last_response = false;
        bool present = false; // removed or never added: unreachable (§6.3)
    };

    // Fixed capacity, built at create: adding a peer never allocates (§6.3).
    class KeyIndex {
    public:
        explicit KeyIndex(usize max_keys);
        [[nodiscard]] std::optional<PeerId> find(crypto::X25519PublicKey const& k) const noexcept;
        void insert(crypto::X25519PublicKey const& k, PeerId id) noexcept;
        void erase(crypto::X25519PublicKey const& k) noexcept;

    private:
        struct Entry {
            crypto::X25519PublicKey key{};
            PeerId id{};
            bool used = false;
        };
        [[nodiscard]] usize home(crypto::X25519PublicKey const& k) const noexcept;
        std::vector<Entry> table_; // linear probing; power of two, at most half full
    };

    HandshakeEngine(crypto::LockedArray<Secrets> secrets,
                    crypto::LockedArray<PeerSecrets> peer_secrets,
                    crypto::LockedArray<PeerSetup> setup, HandshakeConfig config, RandomSource& rng,
                    IndexTable& indices, SessionTable& sessions);

    // Adds `remote_static` at `slot` (at most one past the last). False on a low-order key.
    [[nodiscard]] std::expected<void, HandshakeError>
    add_at(PeerId slot, crypto::X25519PublicKey const& remote_static,
           std::span<u8 const, 32> psk) noexcept;

    [[nodiscard]] bool install_allowed(PeerId peer, bool initiator) const noexcept
    {
        return install_gate_.allows == nullptr ||
               install_gate_.allows(install_gate_.ctx, peer, initiator);
    }
    [[nodiscard]] Secrets& secrets() noexcept { return secrets_[0]; }
    [[nodiscard]] Secrets const& secrets() const noexcept { return secrets_[0]; }

    // The peer whose handshake owns `local_index`, if any.
    [[nodiscard]] Peer* handshake_owner(u32 local_index) noexcept;

    // A fresh local index for `peer`'s handshake that the index policy
    // accepts.
    [[nodiscard]] std::optional<u32> allocate_index(PeerId peer) noexcept;

    crypto::LockedArray<Secrets> secrets_;          // exactly one element
    crypto::LockedArray<PeerSecrets> peer_secrets_; // parallel to peers_
    crypto::LockedArray<PeerSetup> setup_;          // one per slot, all built at create
    RandomSource* rng_;                             // not owned; outlives the engine
    IndexTable* indices_;                           // not owned; outlives the engine
    SessionTable* sessions_;                        // not owned; outlives the engine
    IndexPolicy index_policy_;
    InstallGate install_gate_;
    RateLimiter limiter_;
    std::vector<Peer> peers_; // PeerId is the position; grows only up to max_peers
    KeyIndex by_static_;
};

} // namespace styx::session
