#pragma once

// The handshake engine: the responder pipeline (feature 1 §3), the
// initiator's side of the handshake, and cookie replies. One per local
// identity, owned by the handshake thread (§6.1 routes handshake messages to
// their own queue and thread; invariant 5).
//
// Not here yet (later milestones; decision 0014): the index table (M4)
// behind IndexAllocator, and installing keypairs in slots (M4): the engine
// returns the new Session for the caller to install.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/x25519.hpp"
#include "styx/proto/constants.hpp"
#include "styx/session/cookie.hpp"
#include "styx/session/noise.hpp"
#include "styx/session/random.hpp"
#include "styx/session/rate_limiter.hpp"
#include "styx/session/tai64n.hpp"

#include <array>
#include <expected>
#include <span>
#include <unordered_map>
#include <vector>

namespace styx::session {

// Allocates local indices for handshakes (§4.1). The real allocator is the
// index table of M4; this interface is its seam.
class IndexAllocator {
public:
    IndexAllocator() = default;
    virtual ~IndexAllocator() = default;
    IndexAllocator(IndexAllocator const&) = delete;
    IndexAllocator& operator=(IndexAllocator const&) = delete;
    IndexAllocator(IndexAllocator&&) = delete;
    IndexAllocator& operator=(IndexAllocator&&) = delete;

    [[nodiscard]] virtual u32 allocate() noexcept = 0;
    virtual void release(u32 index) noexcept = 0;
};

enum class PeerId : u32 {};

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
};

struct Outcome {
    enum class Kind : u8 {
        drop,
        send_cookie_reply,   // send `cookie_reply` to the source, drop the message
        send_response,       // send `response`; `session` is the new keypair (responder)
        session_established, // `session` is the new keypair (initiator)
        cookie_stored,       // a cookie reply was accepted
    };

    Kind kind = Kind::drop;
    DropReason reason = DropReason::malformed; // when kind == drop
    PeerId peer{};
    std::array<u8, proto::response_size> response{};
    std::array<u8, proto::cookie_reply_size> cookie_reply{};
    Session session;
};

struct HandshakeConfig {
    RateLimiterConfig rate_limit{};
};

class HandshakeEngine {
public:
    HandshakeEngine(StaticIdentity identity, HandshakeConfig config, RandomSource& rng,
                    IndexAllocator& indices);

    [[nodiscard]] crypto::X25519PublicKey const& public_key() const noexcept;

    // Adds a peer. Fails if its key gives an all-zero DH (a low-order key).
    [[nodiscard]] std::expected<PeerId, HandshakeError>
    add_peer(crypto::X25519PublicKey const& remote_static, std::span<u8 const, 32> psk);

    // Initiator: message 1 to `peer`, mac1 and mac2 included. Replaces any
    // pending handshake with that peer.
    [[nodiscard]] std::expected<std::array<u8, proto::initiation_size>, HandshakeError>
    create_initiation(PeerId peer_id, MonoTime now, WallTime wall) noexcept;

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
    [[nodiscard]] u64 dh_operations() const noexcept { return scratch_.dh_operations; }
    [[nodiscard]] bool scratch_wiped() const noexcept { return scratch_.secrets_zero(); }

private:
    struct Peer {
        PeerKeys keys;
        CookieGenerator cookies;
        TimestampSource timestamps;
        InitiatorState pending;      // our initiation, if active
        Tai64n greatest_timestamp{}; // §3 step 8
        bool has_timestamp = false;
        MonoTime last_initiation{}; // §3 step 9
        bool has_last_initiation = false;
        u32 last_response_index = 0; // to match a cookie reply to our response
        bool has_last_response = false;

        explicit Peer(crypto::X25519PublicKey const& remote)
            : cookies(remote)
        {
        }
    };

    struct KeyHash {
        [[nodiscard]] usize operator()(crypto::X25519PublicKey const& k) const noexcept;
    };

    [[nodiscard]] Peer* find_pending(u32 local_index) noexcept;

    StaticIdentity identity_;
    RandomSource* rng_;       // not owned; outlives the engine
    IndexAllocator* indices_; // not owned; outlives the engine
    CookieChecker checker_;
    RateLimiter limiter_;
    Scratch scratch_;
    std::vector<Peer> peers_; // fixed after configuration; PeerId is the position
    std::unordered_map<crypto::X25519PublicKey, PeerId, KeyHash> by_static_;
};

} // namespace styx::session
