#pragma once

// The Noise_IKpsk2 message computations (feature 1 §2.2), written by hand on
// the M2 crypto wrappers (K1, decision 0007). Message bytes up to mac1 only:
// mac1 and mac2 belong to cookie.hpp.
//
// Every intermediate secret (DH results, AEAD keys, τ, working copies of the
// chaining key and hash, the responder's ephemeral) lives in a Scratch, which
// each function wipes on every return path, success or error. State that must
// survive a call (a pending initiation, a consumed initiation) is in the
// state structs, which zeroize on destruction and wipe() when finished.

#include "styx/core/types.hpp"
#include "styx/crypto/secret.hpp"
#include "styx/crypto/x25519.hpp"
#include "styx/proto/constants.hpp"
#include "styx/proto/messages.hpp"
#include "styx/session/tai64n.hpp"

#include <expected>
#include <span>

namespace styx::session {

enum class HandshakeError : u8 {
    all_zero_dh,       // a DH result was 32 zero bytes (§2.1)
    decryption_failed, // an AEAD in the handshake did not authenticate
    no_index,          // the index table is full (engine level, §4.3)
    key_in_use,        // another peer holds this public key (Feature 5 §6.3)
};

struct StaticIdentity {
    crypto::SecretKey32 private_key;
    crypto::X25519PublicKey public_key{};

    [[nodiscard]] static StaticIdentity from_private(std::span<u8 const, 32> private_key) noexcept;
};

// Per-peer keys, computed when the peer is added (§2.2: "static per peer
// pair: precompute at peer add").
struct PeerKeys {
    crypto::X25519PublicKey remote_static{};
    crypto::SecretKey32 psk;           // 32 zero bytes if unset
    crypto::SecretKey32 static_static; // DH(S_local, S_remote)
};

[[nodiscard]] std::expected<void, HandshakeError>
make_peer_keys(PeerKeys& out, StaticIdentity const& local, crypto::X25519PublicKey const& remote,
               std::span<u8 const, 32> psk) noexcept;

// Temporaries of one handshake computation. Wiped on every exit path.
struct Scratch {
    crypto::SecretKey32 chaining_key;
    crypto::SecretKey32 hash;
    crypto::SecretKey32 key;
    crypto::SecretKey32 tau;
    crypto::SecretKey32 dh;
    crypto::SecretKey32 ephemeral; // the responder's E_r, drawn by the caller
    u64 dh_operations = 0;         // statistics, not secret: never wiped

    void wipe() noexcept;
    [[nodiscard]] bool secrets_zero() const noexcept;
};

// The initiator's pending handshake after message 1.
struct InitiatorState {
    crypto::SecretKey32 chaining_key;
    crypto::SecretKey32 hash;
    crypto::SecretKey32 ephemeral_private;
    u32 sender_index = 0;
    bool active = false;

    void wipe() noexcept;
};

// The responder's state after consuming message 1.
struct ResponderState {
    crypto::SecretKey32 chaining_key;
    crypto::SecretKey32 hash;
    crypto::X25519PublicKey remote_ephemeral{};
    crypto::X25519PublicKey remote_static{};
    Tai64n timestamp{};
    u32 remote_index = 0;

    void wipe() noexcept;
};

// Transport keys after message 2 (§2.2: the initiator sends with T1 and
// receives with T2; the responder the reverse).
struct Session {
    crypto::SecretKey32 send_key;
    crypto::SecretKey32 recv_key;
    u32 local_index = 0;  // peers send this in receiver_index
    u32 remote_index = 0; // we send this in receiver_index
    bool we_initiated = false;
};

// Message 1, bytes [0, 116). `state` receives the pending handshake.
[[nodiscard]] std::expected<void, HandshakeError>
create_initiation(std::span<u8, proto::initiation_size> out, InitiatorState& state,
                  StaticIdentity const& local, PeerKeys const& peer,
                  crypto::SecretKey32 const& ephemeral_private, u32 sender_index,
                  Tai64n const& timestamp, Scratch& scratch) noexcept;

// §3 step 5: consume e, es, s and decrypt the initiator's static key into
// `state.remote_static`. `state` is wiped on failure.
[[nodiscard]] std::expected<void, HandshakeError>
consume_initiation_static(ResponderState& state, proto::InitiationView const& msg,
                          StaticIdentity const& local, Scratch& scratch) noexcept;

// §3 step 7: consume ss (precomputed) and decrypt the timestamp into
// `state.timestamp`. `state` is wiped on failure.
[[nodiscard]] std::expected<void, HandshakeError>
consume_initiation_timestamp(ResponderState& state, proto::InitiationView const& msg,
                             PeerKeys const& peer, Scratch& scratch) noexcept;

// §3 step 10: message 2, bytes [0, 60), with ephemeral `scratch.ephemeral`
// (drawn by the caller), and the session. `state` is wiped on every path.
[[nodiscard]] std::expected<void, HandshakeError>
create_response(std::span<u8, proto::response_size> out, Session& session, ResponderState& state,
                PeerKeys const& peer, u32 sender_index, Scratch& scratch) noexcept;

// The initiator consumes message 2. On failure `state` is left exactly as it
// was, so a forged response cannot cancel the pending handshake. On success
// `state` is wiped.
[[nodiscard]] std::expected<void, HandshakeError>
consume_response(Session& session, InitiatorState& state, proto::ResponseView const& msg,
                 StaticIdentity const& local, PeerKeys const& peer, Scratch& scratch) noexcept;

} // namespace styx::session
