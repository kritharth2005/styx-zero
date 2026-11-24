#include "styx/session/noise.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/aead.hpp"
#include "styx/crypto/blake2s.hpp"
#include "styx/crypto/kdf.hpp"
#include "styx/crypto/secret.hpp"
#include "styx/crypto/x25519.hpp"
#include "styx/proto/constants.hpp"
#include "styx/proto/messages.hpp"
#include "styx/session/tai64n.hpp"

#include <algorithm>
#include <array>
#include <expected>
#include <span>

namespace styx::session {
namespace {

using crypto::SecretKey32;
namespace L = proto::layout;

constexpr usize key_size = 32;
constexpr usize tag_size = crypto::aead_tag_size;
// Largest HASH(H ‖ x) input: H and the 48-byte encrypted static.
constexpr usize mix_buffer_size = key_size + L::encrypted_static_size;

// Wipes the scratch when the computation returns, whichever way.
class ScratchGuard {
public:
    explicit ScratchGuard(Scratch& s) noexcept
        : s_(s)
    {
    }
    ~ScratchGuard() { s_.wipe(); }
    ScratchGuard(ScratchGuard const&) = delete;
    ScratchGuard& operator=(ScratchGuard const&) = delete;
    ScratchGuard(ScratchGuard&&) = delete;
    ScratchGuard& operator=(ScratchGuard&&) = delete;

private:
    Scratch& s_;
};

// Wipes `state` when the computation returns, unless it succeeded.
template <typename State>
class WipeUnlessCommitted {
public:
    explicit WipeUnlessCommitted(State& s) noexcept
        : s_(s)
    {
    }
    ~WipeUnlessCommitted()
    {
        if (!committed_) {
            s_.wipe();
        }
    }
    void commit() noexcept { committed_ = true; }
    WipeUnlessCommitted(WipeUnlessCommitted const&) = delete;
    WipeUnlessCommitted& operator=(WipeUnlessCommitted const&) = delete;
    WipeUnlessCommitted(WipeUnlessCommitted&&) = delete;
    WipeUnlessCommitted& operator=(WipeUnlessCommitted&&) = delete;

private:
    State& s_;
    bool committed_ = false;
};

void copy(SecretKey32& dst, SecretKey32 const& src) noexcept
{
    std::ranges::copy(src.bytes(), dst.mutable_bytes().begin());
}

// h = HASH(h ‖ data)
void mix_hash(SecretKey32& h, std::span<u8 const> data) noexcept
{
    STYX_ASSERT(data.size() <= mix_buffer_size - key_size);
    std::array<u8, mix_buffer_size> buf{};
    std::ranges::copy(h.bytes(), buf.begin());
    std::ranges::copy(data, buf.begin() + key_size);
    crypto::hash(h.mutable_bytes(), std::span{buf}.first(key_size + data.size()));
    crypto::zeroize(buf);
}

// C = HASH(CONSTRUCTION); H = HASH(C ‖ IDENTIFIER); H = HASH(H ‖ S_r_pub)
void initialize(SecretKey32& c, SecretKey32& h, crypto::X25519PublicKey const& responder) noexcept
{
    auto const construction = proto::v1::construction;
    auto const identifier = proto::v1::identifier;
    std::array<u8, key_size + 64> buf{};
    STYX_ASSERT(construction.size() <= buf.size());
    STYX_ASSERT(identifier.size() <= 64);
    std::ranges::copy(construction, buf.begin());
    crypto::hash(c.mutable_bytes(), std::span{buf}.first(construction.size()));
    std::ranges::copy(c.bytes(), buf.begin());
    std::ranges::copy(identifier, buf.begin() + key_size);
    crypto::hash(h.mutable_bytes(), std::span{buf}.first(key_size + identifier.size()));
    mix_hash(h, responder);
}

[[nodiscard]] std::expected<void, HandshakeError> dh(SecretKey32& out, SecretKey32 const& priv,
                                                     std::span<u8 const, key_size> pub,
                                                     Scratch& s) noexcept
{
    ++s.dh_operations;
    if (!crypto::x25519_dh(out, priv, pub)) {
        return std::unexpected(HandshakeError::all_zero_dh);
    }
    return {};
}

void write_u32_le(std::span<u8> out, usize off, u32 v) noexcept
{
    for (usize i = 0; i < 4; ++i) {
        out[off + i] = static_cast<u8>(v >> (8U * i));
    }
}

} // namespace

StaticIdentity StaticIdentity::from_private(std::span<u8 const, 32> private_key) noexcept
{
    StaticIdentity id{.private_key = SecretKey32{private_key}, .public_key = {}};
    id.public_key = crypto::x25519_public_key(id.private_key);
    return id;
}

std::expected<void, HandshakeError> make_peer_keys(PeerKeys& out, StaticIdentity const& local,
                                                   crypto::X25519PublicKey const& remote,
                                                   std::span<u8 const, 32> psk) noexcept
{
    out.remote_static = remote;
    out.psk = SecretKey32{psk};
    if (!crypto::x25519_dh(out.static_static, local.private_key, remote)) {
        out.psk.wipe();
        return std::unexpected(HandshakeError::all_zero_dh);
    }
    return {};
}

void Scratch::wipe() noexcept
{
    chaining_key.wipe();
    hash.wipe();
    key.wipe();
    tau.wipe();
    dh.wipe();
    ephemeral.wipe();
}

bool Scratch::secrets_zero() const noexcept
{
    auto zero = [](SecretKey32 const& k) {
        return std::ranges::all_of(k.bytes(), [](u8 b) { return b == 0; });
    };
    return zero(chaining_key) && zero(hash) && zero(key) && zero(tau) && zero(dh) &&
           zero(ephemeral);
}

void InitiatorState::wipe() noexcept
{
    chaining_key.wipe();
    hash.wipe();
    ephemeral_private.wipe();
    sender_index = 0;
    active = false;
}

void ResponderState::wipe() noexcept
{
    chaining_key.wipe();
    hash.wipe();
    remote_ephemeral = {};
    remote_static = {};
    timestamp = {};
    remote_index = 0;
}

std::expected<void, HandshakeError>
create_initiation(std::span<u8, proto::initiation_size> out, InitiatorState& state,
                  StaticIdentity const& local, PeerKeys const& peer,
                  SecretKey32 const& ephemeral_private, u32 sender_index, Tai64n const& timestamp,
                  Scratch& scratch) noexcept
{
    ScratchGuard const guard(scratch);
    state.wipe();
    auto& c = scratch.chaining_key;
    auto& h = scratch.hash;
    auto& k = scratch.key;
    std::ranges::fill(out, u8{0});

    initialize(c, h, peer.remote_static);
    auto const e_pub = crypto::x25519_public_key(ephemeral_private);
    crypto::kdf1(c, c.bytes(), e_pub);
    mix_hash(h, e_pub);
    if (auto r = dh(scratch.dh, ephemeral_private, peer.remote_static, scratch); !r) {
        return r;
    }
    crypto::kdf2(c, k, c.bytes(), scratch.dh.bytes());

    // encrypted_static = AEAD(k, 0, S_i_pub, H)
    auto enc_static = out.subspan<L::init_encrypted_static, L::encrypted_static_size>();
    std::ranges::copy(local.public_key, enc_static.begin());
    crypto::aead_encrypt(k, 0, h.bytes(), enc_static.first<key_size>(),
                         enc_static.subspan<key_size, tag_size>());
    mix_hash(h, enc_static);

    // (C, k) = KDF2(C, DH(S_i, S_r)), precomputed at peer add.
    crypto::kdf2(c, k, c.bytes(), peer.static_static.bytes());
    auto enc_ts = out.subspan<L::init_encrypted_timestamp, L::encrypted_timestamp_size>();
    std::ranges::copy(timestamp, enc_ts.begin());
    crypto::aead_encrypt(k, 0, h.bytes(), enc_ts.first<tai64n_size>(),
                         enc_ts.subspan<tai64n_size, tag_size>());
    mix_hash(h, enc_ts);

    out[0] = static_cast<u8>(proto::MessageType::initiation);
    write_u32_le(out, L::init_sender_index, sender_index);
    std::ranges::copy(e_pub, out.begin() + L::init_ephemeral);

    copy(state.chaining_key, c);
    copy(state.hash, h);
    copy(state.ephemeral_private, ephemeral_private);
    state.sender_index = sender_index;
    state.active = true;
    return {};
}

std::expected<void, HandshakeError> consume_initiation_static(ResponderState& state,
                                                              proto::InitiationView const& msg,
                                                              StaticIdentity const& local,
                                                              Scratch& scratch) noexcept
{
    ScratchGuard const guard(scratch);
    WipeUnlessCommitted<ResponderState> wipe_state(state);
    auto& c = scratch.chaining_key;
    auto& h = scratch.hash;
    auto& k = scratch.key;

    initialize(c, h, local.public_key);
    auto const e = msg.unencrypted_ephemeral();
    crypto::kdf1(c, c.bytes(), e);
    mix_hash(h, e);
    if (auto r = dh(scratch.dh, local.private_key, e, scratch); !r) {
        return r;
    }
    crypto::kdf2(c, k, c.bytes(), scratch.dh.bytes());

    std::array<u8, L::encrypted_static_size> buf{};
    std::ranges::copy(msg.encrypted_static(), buf.begin());
    if (!crypto::aead_decrypt(k, 0, h.bytes(), std::span{buf}.first<key_size>(),
                              std::span{buf}.subspan<key_size, tag_size>())) {
        return std::unexpected(HandshakeError::decryption_failed);
    }
    mix_hash(h, msg.encrypted_static());

    copy(state.chaining_key, c);
    copy(state.hash, h);
    std::ranges::copy(e, state.remote_ephemeral.begin());
    std::copy_n(buf.begin(), key_size, state.remote_static.begin());
    state.remote_index = msg.sender_index();
    wipe_state.commit();
    return {};
}

std::expected<void, HandshakeError> consume_initiation_timestamp(ResponderState& state,
                                                                 proto::InitiationView const& msg,
                                                                 PeerKeys const& peer,
                                                                 Scratch& scratch) noexcept
{
    ScratchGuard const guard(scratch);
    WipeUnlessCommitted<ResponderState> wipe_state(state);
    auto& c = scratch.chaining_key;
    auto& h = scratch.hash;
    auto& k = scratch.key;
    copy(c, state.chaining_key);
    copy(h, state.hash);

    crypto::kdf2(c, k, c.bytes(), peer.static_static.bytes());
    std::array<u8, L::encrypted_timestamp_size> buf{};
    std::ranges::copy(msg.encrypted_timestamp(), buf.begin());
    if (!crypto::aead_decrypt(k, 0, h.bytes(), std::span{buf}.first<tai64n_size>(),
                              std::span{buf}.subspan<tai64n_size, tag_size>())) {
        return std::unexpected(HandshakeError::decryption_failed);
    }
    mix_hash(h, msg.encrypted_timestamp());

    copy(state.chaining_key, c);
    copy(state.hash, h);
    std::copy_n(buf.begin(), tai64n_size, state.timestamp.begin());
    wipe_state.commit();
    return {};
}

std::expected<void, HandshakeError> create_response(std::span<u8, proto::response_size> out,
                                                    Session& session, ResponderState& state,
                                                    PeerKeys const& peer, u32 sender_index,
                                                    Scratch& scratch) noexcept
{
    ScratchGuard const guard(scratch);
    // The consumed initiation is used up whatever happens: never committed.
    WipeUnlessCommitted<ResponderState> const wipe_state(state);
    auto& c = scratch.chaining_key;
    auto& h = scratch.hash;
    auto& k = scratch.key;
    auto const& e_r = scratch.ephemeral;
    copy(c, state.chaining_key);
    copy(h, state.hash);
    std::ranges::fill(out, u8{0});

    auto const e_pub = crypto::x25519_public_key(e_r);
    crypto::kdf1(c, c.bytes(), e_pub);
    mix_hash(h, e_pub);
    if (auto r = dh(scratch.dh, e_r, state.remote_ephemeral, scratch); !r) {
        return r;
    }
    crypto::kdf1(c, c.bytes(), scratch.dh.bytes());
    if (auto r = dh(scratch.dh, e_r, peer.remote_static, scratch); !r) {
        return r;
    }
    crypto::kdf1(c, c.bytes(), scratch.dh.bytes());
    crypto::kdf3(c, scratch.tau, k, c.bytes(), peer.psk.bytes());
    mix_hash(h, scratch.tau.bytes());

    // encrypted_nothing = AEAD(k, 0, empty, H): just the tag.
    auto tag = out.subspan<L::resp_encrypted_nothing, L::encrypted_nothing_size>();
    crypto::aead_encrypt(k, 0, h.bytes(), std::span<u8>{}, tag);
    mix_hash(h, tag);

    out[0] = static_cast<u8>(proto::MessageType::response);
    write_u32_le(out, L::resp_sender_index, sender_index);
    write_u32_le(out, L::resp_receiver_index, state.remote_index);
    std::ranges::copy(e_pub, out.begin() + L::resp_ephemeral);

    // (T1, T2) = KDF2(C, empty); the responder sends with T2.
    crypto::kdf2(session.recv_key, session.send_key, c.bytes(), std::span<u8 const>{});
    session.local_index = sender_index;
    session.remote_index = state.remote_index;
    session.we_initiated = false;
    return {}; // `state` is wiped by wipe_state: §2.2 zeroes C and H after the split
}

std::expected<void, HandshakeError>
consume_response(Session& session, InitiatorState& state, proto::ResponseView const& msg,
                 StaticIdentity const& local, PeerKeys const& peer, Scratch& scratch) noexcept
{
    STYX_ASSERT(state.active);
    ScratchGuard const guard(scratch);
    auto& c = scratch.chaining_key;
    auto& h = scratch.hash;
    auto& k = scratch.key;
    // Work on copies: `state` must stay as it was unless this succeeds.
    copy(c, state.chaining_key);
    copy(h, state.hash);

    auto const e_r = msg.unencrypted_ephemeral();
    crypto::kdf1(c, c.bytes(), e_r);
    mix_hash(h, e_r);
    if (auto r = dh(scratch.dh, state.ephemeral_private, e_r, scratch); !r) {
        return r;
    }
    crypto::kdf1(c, c.bytes(), scratch.dh.bytes());
    if (auto r = dh(scratch.dh, local.private_key, e_r, scratch); !r) {
        return r;
    }
    crypto::kdf1(c, c.bytes(), scratch.dh.bytes());
    crypto::kdf3(c, scratch.tau, k, c.bytes(), peer.psk.bytes());
    mix_hash(h, scratch.tau.bytes());

    if (!crypto::aead_decrypt(k, 0, h.bytes(), std::span<u8>{}, msg.encrypted_nothing())) {
        return std::unexpected(HandshakeError::decryption_failed);
    }
    mix_hash(h, msg.encrypted_nothing()); // §2.2; H is zeroed with the scratch right after

    // The initiator sends with T1.
    crypto::kdf2(session.send_key, session.recv_key, c.bytes(), std::span<u8 const>{});
    session.local_index = state.sender_index;
    session.remote_index = msg.sender_index();
    session.we_initiated = true;
    state.wipe(); // §2.2: E_priv, C and H are zeroed after the split
    return {};
}

} // namespace styx::session
