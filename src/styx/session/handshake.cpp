#include "styx/session/handshake.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/locked_array.hpp"
#include "styx/crypto/locked_memory.hpp"
#include "styx/crypto/secret.hpp"
#include "styx/crypto/x25519.hpp"
#include "styx/proto/constants.hpp"
#include "styx/proto/messages.hpp"
#include "styx/session/cookie.hpp"
#include "styx/session/index_table.hpp"
#include "styx/session/keypair.hpp"
#include "styx/session/memlock.hpp"
#include "styx/session/noise.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/random.hpp"
#include "styx/session/rcu.hpp"
#include "styx/session/sessions.hpp"
#include "styx/session/tai64n.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <expected>
#include <optional>
#include <span>
#include <utility>

namespace styx::session {
namespace {

constexpr i64 flood_interval_ns = proto::initiation_flood_interval_ms * ns_per_ms;

DropReason reason_of(HandshakeError e) noexcept
{
    switch (e) {
    case HandshakeError::all_zero_dh:
        return DropReason::all_zero_dh;
    case HandshakeError::decryption_failed:
        return DropReason::decryption_failed;
    case HandshakeError::no_index:
        return DropReason::no_index;
    case HandshakeError::key_in_use: // only from add_staged
        break;
    }
    return DropReason::decryption_failed;
}

Outcome drop(DropReason reason) noexcept
{
    Outcome o;
    o.kind = Outcome::Kind::drop;
    o.reason = reason;
    return o;
}

// Wipes the engine's working state on every return from a pipeline call.
// The Noise functions already wipe the scratch; this also covers the
// responder's ephemeral, which the engine draws into the scratch itself, and
// the consumed message 1 and session keys of a handshake that failed late.
template <class Secrets>
class WorkGuard {
public:
    explicit WorkGuard(Secrets& s) noexcept
        : s_(s)
    {
    }
    ~WorkGuard() { s_.wipe_work(); }
    WorkGuard(WorkGuard const&) = delete;
    WorkGuard& operator=(WorkGuard const&) = delete;
    WorkGuard(WorkGuard&&) = delete;
    WorkGuard& operator=(WorkGuard&&) = delete;

private:
    Secrets& s_;
};

} // namespace

HandshakeEngine::KeyIndex::KeyIndex(usize max_keys)
    : table_(std::bit_ceil(std::max<usize>(2 * max_keys, 2)))
{
}

usize HandshakeEngine::KeyIndex::home(crypto::X25519PublicKey const& k) const noexcept
{
    // Keys come from configuration, never the network: a plain hash is enough.
    u64 v = 0;
    for (usize i = 0; i < 8; ++i) {
        v |= static_cast<u64>(k.at(i)) << (8U * i);
    }
    return static_cast<usize>(v) & (table_.size() - 1);
}

std::optional<PeerId>
HandshakeEngine::KeyIndex::find(crypto::X25519PublicKey const& k) const noexcept
{
    for (usize i = home(k);; i = (i + 1) & (table_.size() - 1)) {
        Entry const& e = table_[i];
        if (!e.used) {
            return std::nullopt;
        }
        if (e.key == k) {
            return e.id;
        }
    }
}

void HandshakeEngine::KeyIndex::insert(crypto::X25519PublicKey const& k, PeerId id) noexcept
{
    usize i = home(k);
    while (table_[i].used) {
        i = (i + 1) & (table_.size() - 1);
    }
    table_[i] = Entry{.key = k, .id = id, .used = true};
}

void HandshakeEngine::KeyIndex::erase(crypto::X25519PublicKey const& k) noexcept
{
    usize const mask = table_.size() - 1;
    usize hole = home(k);
    while (table_[hole].used && table_[hole].key != k) {
        hole = (hole + 1) & mask;
    }
    if (!table_[hole].used) {
        return;
    }
    // Backward-shift deletion keeps every probe chain unbroken without tombstones.
    for (usize j = (hole + 1) & mask; table_[j].used; j = (j + 1) & mask) {
        usize const h = home(table_[j].key);
        if (((j - h) & mask) >= ((j - hole) & mask)) {
            table_[hole] = table_[j];
            hole = j;
        }
    }
    table_[hole] = Entry{};
}

void HandshakeEngine::Secrets::wipe_work() noexcept
{
    scratch.wipe();
    responder.wipe();
    session.send_key.wipe();
    session.recv_key.wipe();
    session.local_index = 0;
    session.remote_index = 0;
    session.we_initiated = false;
    ephemeral.wipe();
}

usize HandshakeEngine::locked_bytes(usize max_peers) noexcept
{
    return crypto::LockedRegion::rounded_size(crypto::LockedArray<Secrets>::bytes_for(1)) +
           crypto::LockedRegion::rounded_size(
               crypto::LockedArray<PeerSecrets>::bytes_for(max_peers)) +
           crypto::LockedRegion::rounded_size(crypto::LockedArray<PeerSetup>::bytes_for(max_peers));
}

std::expected<HandshakeEngine, MemlockError>
HandshakeEngine::create(StaticIdentity identity, HandshakeConfig config, RandomSource& rng,
                        IndexTable& indices, SessionTable& sessions)
{
    usize const max_peers = sessions.max_peers();
    auto fail = [&](crypto::LockedMemoryError const& e) {
        return std::unexpected(MemlockError{
            .cause = e, .budget = memlock_budget(max_peers, sessions.keypair_capacity())});
    };
    auto secrets = crypto::LockedArray<Secrets>::create(1);
    if (!secrets) {
        return fail(secrets.error()); // `identity` is wiped as it goes out of scope
    }
    auto peer_secrets = crypto::LockedArray<PeerSecrets>::create(max_peers);
    if (!peer_secrets) {
        return fail(peer_secrets.error());
    }
    auto setup = crypto::LockedArray<PeerSetup>::create(max_peers);
    if (!setup) {
        return fail(setup.error());
    }
    // Moving a Secret wipes the source: the private key now exists only in
    // locked memory (and in whatever the caller built `identity` from).
    secrets->emplace_back(std::move(identity));
    return HandshakeEngine(std::move(*secrets), std::move(*peer_secrets), std::move(*setup), config,
                           rng, indices, sessions);
}

HandshakeEngine::HandshakeEngine(crypto::LockedArray<Secrets> secrets,
                                 crypto::LockedArray<PeerSecrets> peer_secrets,
                                 crypto::LockedArray<PeerSetup> setup, HandshakeConfig config,
                                 RandomSource& rng, IndexTable& indices, SessionTable& sessions)
    : secrets_(std::move(secrets))
    , peer_secrets_(std::move(peer_secrets))
    , setup_(std::move(setup))
    , rng_(&rng)
    , indices_(&indices)
    , sessions_(&sessions)
    , index_policy_(config.index_policy)
    , install_gate_(config.install_gate)
    , limiter_(config.rate_limit, rng)
    , by_static_(peer_secrets_.capacity())
{
    // Every slot exists from the start, absent until added (§6.3).
    usize const n = peer_secrets_.capacity();
    peers_.resize(n);
    for (usize i = 0; i < n; ++i) {
        peers_[i].secrets = &peer_secrets_.emplace_back(crypto::X25519PublicKey{});
        setup_.emplace_back();
    }
}

std::optional<u32> HandshakeEngine::allocate_index(PeerId peer) noexcept
{
    if (index_policy_.accepts == nullptr) {
        return indices_->allocate();
    }
    // The table's filter sees only the index; bind the peer for this call.
    struct Bound {
        IndexPolicy const* policy;
        PeerId peer;
    };
    Bound const bound{.policy = &index_policy_, .peer = peer};
    auto const accepts = [](void const* ctx, u32 index) noexcept {
        auto const* b = static_cast<Bound const*>(ctx);
        return b->policy->accepts(b->policy->ctx, b->peer, index);
    };
    return indices_->allocate(IndexTable::Filter{.accepts = accepts, .ctx = &bound});
}

crypto::X25519PublicKey const& HandshakeEngine::public_key() const noexcept
{
    return secrets().identity.public_key;
}

bool HandshakeEngine::scratch_wiped() const noexcept
{
    return secrets().scratch.secrets_zero();
}

HandshakeEngine::SecretLocations HandshakeEngine::secret_locations(PeerId peer) const noexcept
{
    auto const& s = secrets();
    auto const& p = *peers_.at(static_cast<usize>(peer)).secrets;
    return {.static_private = s.identity.private_key.bytes(),
            .cookie_secret = s.checker.secret_location(),
            .psk = p.keys.psk.bytes(),
            .static_static = p.keys.static_static.bytes(),
            .pending_ephemeral = p.pending.ephemeral_private.bytes(),
            .stored_cookie = p.cookies.cookie_location(),
            .responder_ephemeral = s.scratch.ephemeral.bytes(),
            .session_keys = s.session.send_key.bytes()};
}

std::expected<PeerId, HandshakeError>
HandshakeEngine::add_peer(crypto::X25519PublicKey const& remote_static, std::span<u8 const, 32> psk)
{
    if (auto const id = by_static_.find(remote_static)) {
        return *id;
    }
    auto const free = std::ranges::find_if(peers_, [](Peer const& p) { return !p.present; });
    STYX_ASSERT(free != peers_.end());
    auto const id = static_cast<PeerId>(free - peers_.begin());
    if (auto r = add_at(id, remote_static, psk); !r) {
        return std::unexpected(r.error());
    }
    return id;
}

std::expected<void, HandshakeError>
HandshakeEngine::add_at(PeerId slot, crypto::X25519PublicKey const& remote_static,
                        std::span<u8 const, 32> psk) noexcept
{
    auto const i = static_cast<usize>(slot);
    STYX_ASSERT(i < peers_.size());
    STYX_ASSERT(!peers_[i].present);
    if (by_static_.find(remote_static)) {
        return std::unexpected(HandshakeError::key_in_use);
    }
    PeerSecrets& ps = peer_secrets_.replace(i, remote_static);
    if (auto r = make_peer_keys(ps.keys, secrets().identity, remote_static, psk); !r) {
        return std::unexpected(r.error()); // make_peer_keys wiped what it wrote
    }
    Peer& peer = peers_[i];
    peer = Peer{};
    peer.secrets = &ps;
    peer.present = true;
    by_static_.insert(remote_static, slot);
    return {};
}

void HandshakeEngine::stage_peer(PeerId slot, crypto::X25519PublicKey const& remote_static,
                                 std::span<u8 const, 32> psk) noexcept
{
    PeerSetup& s = setup_[static_cast<usize>(slot)];
    s.remote_static = remote_static;
    std::ranges::copy(psk, s.psk.mutable_bytes().begin());
}

std::expected<void, HandshakeError> HandshakeEngine::add_staged(PeerId slot) noexcept
{
    PeerSetup& s = setup_[static_cast<usize>(slot)];
    auto r = add_at(slot, s.remote_static, s.psk.bytes());
    s.psk.wipe();
    s.remote_static = {};
    return r;
}

void HandshakeEngine::remove_peer(PeerId slot) noexcept
{
    auto const i = static_cast<usize>(slot);
    if (!present(slot)) {
        return;
    }
    (void)cancel_pending(slot);
    by_static_.erase(peers_[i].secrets->keys.remote_static);
    // The old element's destructor wipes its secrets (invariant 6).
    peers_[i] = Peer{};
    peers_[i].secrets = &peer_secrets_.replace(i, crypto::X25519PublicKey{});
}

TimestampSource& HandshakeEngine::timestamps(PeerId peer) noexcept
{
    return peers_.at(static_cast<usize>(peer)).timestamps;
}

HandshakeEngine::Peer* HandshakeEngine::handshake_owner(u32 local_index) noexcept
{
    // One load from the index table (§4.1), whatever the number of peers.
    auto const e = indices_->find(local_index);
    if (e.kind != IndexTable::Kind::handshake) {
        return nullptr;
    }
    STYX_ASSERT(e.value < peers_.size()); // only the engine binds handshake indices
    return &peers_[e.value];
}

std::expected<std::array<u8, proto::initiation_size>, HandshakeError>
HandshakeEngine::create_initiation(PeerId peer_id, MonoTime now, WallTime wall) noexcept
{
    auto& s = secrets();
    WorkGuard const guard(s);
    auto& peer = peers_.at(static_cast<usize>(peer_id));
    auto& ps = *peer.secrets;
    if (ps.pending.active) {
        indices_->release(ps.pending.sender_index);
        ps.pending.wipe();
    }
    auto const index = allocate_index(peer_id);
    if (!index) {
        return std::unexpected(HandshakeError::no_index);
    }
    // E_i: wiped from the working state when this returns; a copy lives in
    // `pending`.
    rng_->fill(s.ephemeral.mutable_bytes());
    auto const timestamp = peer.timestamps.next(wall);

    std::array<u8, proto::initiation_size> msg{};
    if (auto r = session::create_initiation(msg, ps.pending, s.identity, ps.keys, s.ephemeral,
                                            *index, timestamp, s.scratch);
        !r) {
        indices_->release(*index);
        return std::unexpected(r.error());
    }
    indices_->bind_handshake(*index, peer_id);
    ps.cookies.add_macs(msg, now);
    return msg;
}

bool HandshakeEngine::cancel_pending(PeerId peer_id) noexcept
{
    auto& ps = *peers_.at(static_cast<usize>(peer_id)).secrets;
    if (!ps.pending.active) {
        return false;
    }
    indices_->release(ps.pending.sender_index);
    ps.pending.wipe();
    return true;
}

Outcome HandshakeEngine::on_initiation(std::span<u8 const> datagram, SourceAddress const& src,
                                       bool under_load, MonoTime now) noexcept
{
    auto& s = secrets();
    WorkGuard const guard(s);

    // Step 1: exact length and header (the generated validator).
    auto const msg = proto::InitiationView::parse(datagram);
    if (!msg) {
        return drop(DropReason::malformed);
    }
    // Step 2: mac1, constant-time.
    if (!s.checker.check_mac1(datagram)) {
        return drop(DropReason::bad_mac1);
    }
    // Step 3: under load, a valid mac2 for this source, else a cookie reply.
    if (under_load && !s.checker.check_mac2(datagram, src, now, *rng_)) {
        Outcome o;
        o.kind = Outcome::Kind::send_cookie_reply;
        s.checker.create_reply(o.cookie_reply, datagram, src, now, *rng_);
        return o;
    }
    // Step 4: the per-source token bucket, under load only (decision 0014,
    // as in WireGuard): otherwise many peers behind one NAT address would
    // share 20 initiations per second when nothing is under attack.
    if (under_load && !limiter_.allow(src, now)) {
        return drop(DropReason::rate_limited);
    }
    // Step 5: e, es, s; decrypt the static key (the first DH).
    ResponderState& state = s.responder; // wiped when this returns
    if (auto r = consume_initiation_static(state, *msg, s.identity, s.scratch); !r) {
        return drop(reason_of(r.error()));
    }
    // Step 6: a configured peer.
    auto const found = by_static_.find(state.remote_static);
    if (!found) {
        return drop(DropReason::unknown_peer);
    }
    auto& peer = peers_.at(static_cast<usize>(*found));
    auto& ps = *peer.secrets;
    // Step 7: ss (precomputed); decrypt the timestamp.
    if (auto r = consume_initiation_timestamp(state, *msg, ps.keys, s.scratch); !r) {
        return drop(reason_of(r.error()));
    }
    // Step 8: strictly newer than the greatest timestamp accepted from this peer.
    if (peer.has_timestamp && !tai64n_newer(state.timestamp, peer.greatest_timestamp)) {
        return drop(DropReason::stale_timestamp);
    }
    // Step 9: at most one accepted initiation per peer per 20 ms.
    if (peer.has_last_initiation && now - peer.last_initiation < flood_interval_ns) {
        return drop(DropReason::flood);
    }
    // Feature 3 §6.4: a disabled peer's initiation gets no reply, and
    // changes nothing (its timestamp is not recorded).
    if (!install_allowed(*found, false)) {
        Outcome o = drop(DropReason::refused);
        o.peer = *found;
        return o;
    }
    // Step 10: message 2 (two more DHs) and the new keypair.
    auto const allocated = allocate_index(*found);
    if (!allocated) {
        return drop(DropReason::no_index);
    }
    u32 const index = *allocated;
    Outcome o;
    rng_->fill(s.scratch.ephemeral.mutable_bytes());
    auto const timestamp = state.timestamp;
    Session& session = s.session; // wiped when this returns; its keys move into the keypair
    if (auto r = create_response(o.response, session, state, ps.keys, index, s.scratch); !r) {
        indices_->release(index);
        return drop(reason_of(r.error()));
    }
    indices_->bind_handshake(index, *found);
    // Step 10: the new keypair goes to next (§4.2); a full slab fails cleanly.
    o.keypair = sessions_->install(*found, std::move(session), now);
    if (o.keypair == nullptr) {
        indices_->release(index);
        return drop(DropReason::no_keypair);
    }
    ps.cookies.add_macs(o.response, now);
    peer.greatest_timestamp = timestamp;
    peer.has_timestamp = true;
    peer.last_initiation = now;
    peer.has_last_initiation = true;
    peer.last_response_index = index;
    peer.has_last_response = true;
    o.kind = Outcome::Kind::send_response;
    o.peer = *found;
    return o;
}

Outcome HandshakeEngine::on_response(std::span<u8 const> datagram, SourceAddress const& src,
                                     bool under_load, MonoTime now) noexcept
{
    auto& s = secrets();
    WorkGuard const guard(s);

    auto const msg = proto::ResponseView::parse(datagram);
    if (!msg) {
        return drop(DropReason::malformed);
    }
    if (!s.checker.check_mac1(datagram)) {
        return drop(DropReason::bad_mac1);
    }
    if (under_load && !s.checker.check_mac2(datagram, src, now, *rng_)) {
        Outcome o;
        o.kind = Outcome::Kind::send_cookie_reply;
        s.checker.create_reply(o.cookie_reply, datagram, src, now, *rng_);
        return o;
    }
    u32 const index = msg->receiver_index();
    auto* const peer = handshake_owner(index);
    if (peer == nullptr || !peer->secrets->pending.active ||
        peer->secrets->pending.sender_index != index) {
        return drop(DropReason::unknown_index); // e.g. the index of a response we sent
    }
    Outcome o;
    Session& session = s.session; // wiped when this returns; its keys move into the keypair
    if (auto r = consume_response(session, peer->secrets->pending, *msg, s.identity,
                                  peer->secrets->keys, s.scratch);
        !r) {
        return drop(reason_of(r.error())); // the pending handshake is untouched
    }
    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic): position in peers_
    o.peer = static_cast<PeerId>(peer - peers_.data());
    // Feature 3 §6.4: the initiation was cancelled while it was in flight.
    // The pending handshake is consumed; the session keys are wiped on
    // return (WorkGuard).
    if (!install_allowed(o.peer, true)) {
        indices_->release(index);
        o.kind = Outcome::Kind::drop;
        o.reason = DropReason::refused;
        return o;
    }
    // The keypair becomes current (§4.2). If the slab is full, the handshake
    // is lost (its state was consumed) and its index is released; the caller
    // retries as after any failed handshake.
    o.keypair = sessions_->install(o.peer, std::move(session), now);
    if (o.keypair == nullptr) {
        indices_->release(index);
        return drop(DropReason::no_keypair);
    }
    o.kind = Outcome::Kind::session_established;
    o.needs_confirmation = true;
    return o;
}

Outcome HandshakeEngine::on_cookie_reply(std::span<u8 const> datagram, MonoTime now) noexcept
{
    auto const msg = proto::CookieReplyView::parse(datagram);
    if (!msg) {
        return drop(DropReason::malformed);
    }
    // The reply answers our initiation (its sender index) or our response,
    // whose index is now its keypair's local index (in next until confirmed).
    u32 const index = msg->receiver_index();
    Peer* p = handshake_owner(index);
    if (p == nullptr) {
        auto const e = indices_->find(index);
        if (e.kind == IndexTable::Kind::keypair) {
            RcuReadLock const lock; // the keypair may be retired meanwhile
            if (Keypair const* k = sessions_->keypair_at(e.value); k->local_index == index) {
                p = &peers_.at(static_cast<usize>(k->peer));
            }
        }
    }
    if (p == nullptr) {
        return drop(DropReason::unknown_index);
    }
    bool const ours = (p->secrets->pending.active && p->secrets->pending.sender_index == index) ||
                      (p->has_last_response && p->last_response_index == index);
    if (!ours) {
        return drop(DropReason::unknown_index);
    }
    if (!p->secrets->cookies.consume_reply(*msg, now)) {
        return drop(DropReason::decryption_failed);
    }
    Outcome o;
    o.kind = Outcome::Kind::cookie_stored;
    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic): position in peers_
    o.peer = static_cast<PeerId>(p - peers_.data());
    return o;
}

} // namespace styx::session
