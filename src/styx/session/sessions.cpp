#include "styx/session/sessions.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/aead.hpp"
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
#include "styx/session/rcu.hpp"

#if STYX_FAULT_POINTS
#include "styx/session/inject.hpp"
#endif

#include <urcu/urcu-memb.h>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <expected>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace styx::session {

#if STYX_FAULT_POINTS
bool null_aead = false; // NOLINT(cppcoreguidelines-avoid-non-const-global-variables): test switch
#endif

namespace {

constexpr i64 reject_after_ns = proto::reject_after_time_s * ns_per_s;
constexpr i64 rekey_after_ns = proto::rekey_after_time_s * ns_per_s;
constexpr i64 receive_rekey_ns = proto::receive_rekey_age_s * ns_per_s;
constexpr usize header = proto::data_header_size;
constexpr usize tag_size = crypto::aead_tag_size;

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): (offset, value, width) at every call
void store_le(std::span<u8> out, usize off, u64 v, usize bytes) noexcept
{
    for (usize i = 0; i < bytes; ++i) {
        out[off + i] = static_cast<u8>(v >> (8U * i));
    }
}

// §1.5, decision 0005: min(ALIGN(len, 16), MTU), never shorter than the packet.
usize padded_length(usize len, u32 mtu) noexcept
{
    usize const aligned = (len + proto::padding_multiple - 1) & ~(proto::padding_multiple - 1);
    return std::max(len, std::min(aligned, usize{mtu}));
}

struct Unpacked {
    u64 previous;
    u64 current;
    u64 next;
};

} // namespace

usize SessionTable::locked_bytes(usize keypair_slots) noexcept
{
    return crypto::LockedRegion::rounded_size(
        crypto::ObjectSlab<Keypair>::region_bytes(keypair_slots));
}

std::expected<std::unique_ptr<SessionTable>, MemlockError>
SessionTable::create(SessionConfig config, IndexTable& indices)
{
    STYX_ASSERT(config.max_peers > 0);
    usize const slots =
        config.keypair_slots != 0 ? config.keypair_slots : keypair_slots_for(config.max_peers);
    STYX_ASSERT(slots < empty); // a slot number must fit in 21 bits, below `empty`
    auto slab = crypto::ObjectSlab<Keypair>::create(slots);
    if (!slab) {
        return std::unexpected(
            MemlockError{.cause = slab.error(), .budget = memlock_budget(config.max_peers, slots)});
    }
    // The constructor is private (keypairs point back at their table, so it
    // never moves); make_unique cannot reach it.
    // NOLINTNEXTLINE(cppcoreguidelines-owning-memory)
    return std::unique_ptr<SessionTable>(
        new SessionTable(std::move(*slab), indices, config.max_peers));
}

SessionTable::SessionTable(crypto::ObjectSlab<Keypair> slab, IndexTable& indices, usize max_peers)
    : slab_(std::move(slab))
    , indices_(&indices)
    , peers_(max_peers)
{
}

void SessionTable::wait_until_reclaimed() noexcept
{
    u64 const retired = retired_.load(std::memory_order_relaxed);
    if (retired == 0) {
        return;
    }
    wait_for_reclamation();
    // rcu_barrier() waits with a full fence followed by a relaxed load
    // (liburcu 0.15.7, urcu-call-rcu-impl.h). On x86 nothing orders that
    // load in the C++ memory model (the hardware does), and TSan, which does
    // not model fences, reports the race on every architecture (found
    // 2026-11-30; decision 0015). Each callback ends with a release
    // increment of reclaimed_, so this acquire load orders every callback's
    // accesses before the caller's. By now the counts are equal; the loop
    // does not spin in practice.
    while (reclaimed_.load(std::memory_order_acquire) != retired) {
        wait_for_reclamation();
    }
}

SessionTable::~SessionTable()
{
    for (usize i = 0; i < peers_.size(); ++i) {
        retire_all(static_cast<PeerId>(i));
    }
    // Every RCU callback that frees into the slab must have finished before
    // the slab is unmapped. Not decided by slab_.in_use(): that count is
    // relaxed, so reading 0 does not mean the callback thread has left
    // release() (TSan caught exactly that race, 2026-11-30). The barrier is
    // skipped only if this table never retired a keypair; the destroying
    // thread is ordered after every user of the table, so this read sees
    // every retirement.
    wait_until_reclaimed();
}

bool SessionTable::set_allowed_ips(PeerId peer, std::span<IpPrefix const> prefixes)
{
    auto const i = static_cast<usize>(peer);
    if (i >= peers_.size()) {
        return false;
    }
    allowed_.remove_peer(peer);
    return std::ranges::all_of(
        prefixes, [&](IpPrefix const& prefix) { return allowed_.insert(prefix, peer); });
}

void SessionTable::remove_allowed_ips(PeerId peer)
{
    allowed_.remove_peer(peer);
}

namespace {

Unpacked unpack(u64 w, u32 bits, u64 mask) noexcept
{
    return {.previous = w & mask, .current = (w >> bits) & mask, .next = (w >> (2 * bits)) & mask};
}

u64 pack(Unpacked u, u32 bits) noexcept
{
    return u.previous | (u.current << bits) | (u.next << (2 * bits));
}

} // namespace

// Each Secret member is moved out (and so wiped) one by one; taking the
// Session by value would copy the keys once more into a temporary.
// NOLINTNEXTLINE(cppcoreguidelines-rvalue-reference-param-not-moved)
Keypair* SessionTable::install(PeerId peer, Session&& session, MonoTime now) noexcept
{
    auto const p = static_cast<usize>(peer);
    STYX_ASSERT(p < peers_.size());
    Keypair* const k = slab_.make();
    if (k == nullptr) {
        return nullptr; // §4.3: the slab is full; the handshake fails cleanly
    }
    k->send_key = std::move(session.send_key);
    k->recv_key = std::move(session.recv_key);
    k->local_index = session.local_index;
    k->remote_index = session.remote_index;
    k->created = now;
    k->we_initiated = session.we_initiated;
    k->peer = peer;
    k->owner = this;
    k->rcu.self = k;
    u64 const me = slab_.slot_of(k);

    // Publish in the slots: one CAS, release, so every field above is
    // visible to a thread that acquires the word.
    auto& word = peers_[p].slots;
    u64 old = word.load(std::memory_order_acquire);
    u64 displaced = empty;
    for (;;) {
        auto u = unpack(old, slot_bits, empty);
        if (k->we_initiated) {
            displaced = u.previous; // previous ← current, current ← new
            u = {.previous = u.current, .current = me, .next = u.next};
        } else {
            displaced = u.next; // next ← new; an older next is retired
            u = {.previous = u.previous, .current = u.current, .next = me};
        }
        if (word.compare_exchange_weak(old, pack(u, slot_bits), std::memory_order_acq_rel,
                                       std::memory_order_acquire)) {
            break;
        }
    }
    // Now the receive path can find it by index (invariant 2). Release, as
    // above.
    indices_->bind_keypair(k->local_index, static_cast<u32>(me));
    if (displaced != empty) {
        retire(keypair_of(displaced));
    }
    return k;
}

void SessionTable::retire_all(PeerId peer) noexcept
{
    auto const p = static_cast<usize>(peer);
    STYX_ASSERT(p < peers_.size());
    auto const u =
        unpack(peers_[p].slots.exchange(empty_word, std::memory_order_acq_rel), slot_bits, empty);
    for (u64 const s : {u.previous, u.current, u.next}) {
        if (s != empty) {
            retire(keypair_of(s));
        }
    }
}

void SessionTable::retire(Keypair* k) noexcept
{
    // Out of the index table now, so no new reader finds it; freed (and its
    // keys zeroed) only after every reader that might hold it has left its
    // read-side section (§4.3).
    indices_->release(k->local_index);
    retired_.fetch_add(1, std::memory_order_relaxed);
    urcu_memb_call_rcu(&k->rcu.head, &SessionTable::reclaim);
}

void SessionTable::reclaim(rcu_head* head) noexcept
{
    Keypair* const k = KeypairRcu::from(head)->self;
    SessionTable* const owner = k->owner;
    // ~Keypair zeroizes the keys (Secret's destructor), then the slab
    // zeroizes the whole slot before reusing it.
    owner->slab_.destroy(k);
    // The last access to the table: the destructor may free it right after.
    owner->reclaimed_.fetch_add(1, std::memory_order_release);
}

bool SessionTable::promote(Keypair* k) noexcept
{
    auto& word = peers_[static_cast<usize>(k->peer)].slots;
    u64 const me = slab_.slot_of(k);
    u64 old = word.load(std::memory_order_acquire);
    for (;;) {
        auto const u = unpack(old, slot_bits, empty);
        if (u.next != me) {
            return false; // not in next (already promoted, or replaced)
        }
        // previous ← current, current ← next, next ← null.
        Unpacked const n{.previous = u.current, .current = me, .next = empty};
        if (word.compare_exchange_weak(old, pack(n, slot_bits), std::memory_order_acq_rel,
                                       std::memory_order_acquire)) {
            if (u.previous != empty) {
                retire(keypair_of(u.previous));
            }
            return true;
        }
    }
}

SessionTable::Slots SessionTable::slots(PeerId peer) const noexcept
{
    auto const u = unpack(peers_[static_cast<usize>(peer)].slots.load(std::memory_order_acquire),
                          slot_bits, empty);
    return {.previous = keypair_of(u.previous),
            .current = keypair_of(u.current),
            .next = keypair_of(u.next)};
}

SendResult SessionTable::encrypt(PeerId peer, std::span<TxPacket> packets, u32 mtu,
                                 MonoTime now) noexcept
{
    TxBlock const b = reserve(peer, packets.size(), now);
    if (b.keypair == nullptr) {
        return SendResult{};
    }
    seal(b, packets, mtu);
    return SendResult{.status = SendStatus::ok, .rekey_wanted = b.rekey_wanted};
}

TxBlock SessionTable::reserve(PeerId peer, u64 n, MonoTime now) noexcept
{
    STYX_ASSERT(in_rcu_read_section());
    auto const p = static_cast<usize>(peer);
    STYX_ASSERT(p < peers_.size());
    TxBlock b;
    u64 const w = peers_[p].slots.load(std::memory_order_acquire);
    Keypair* const k = keypair_of(unpack(w, slot_bits, empty).current);
    if (k == nullptr) {
        return b; // §4.2: the responder never sends under next
    }
    i64 const age = now - k->created;
    if (age >= reject_after_ns) {
        return b;
    }
    // §5: one atomic per batch. This can only overshoot the limit by the
    // batches of threads racing at the limit; reaching it takes 2^64 - 2^13
    // packets, which a keypair that dies at 180 s cannot send (decision 0015).
    u64 const first = k->send_counter.fetch_add(n, std::memory_order_relaxed);
    if (first >= proto::reject_after_messages || n > proto::reject_after_messages - first) {
        b.at_limit = true; // the whole block must be below REJECT_AFTER_MESSAGES
        return b;
    }
    b.keypair = k;
    b.first = first;
    // WireGuard's keep_key_fresh (send.c): either side once the next
    // counter is past REKEY_AFTER_MESSAGES, the initiator once the keypair
    // is older than REKEY_AFTER_TIME. Both strict (decision 0031).
    b.rekey_wanted =
        first + n > proto::rekey_after_messages || (k->we_initiated && age > rekey_after_ns);
    return b;
}

void SessionTable::seal(TxBlock const& block, std::span<TxPacket> packets, u32 mtu) noexcept
{
    STYX_ASSERT(in_rcu_read_section());
    Keypair const* const k = block.keypair;
    STYX_ASSERT(k != nullptr);
    for (usize i = 0; i < packets.size(); ++i) {
        auto& pkt = packets[i];
        u64 const counter = block.first + i;
        usize const len = pkt.inner_len;
        usize const plen = padded_length(len, mtu);
        // The caller's buffer contract (§5); a violation is a bug, not input.
        STYX_ASSERT(pkt.buffer.size() >= header + plen + tag_size);
        auto const buf = pkt.buffer;
        std::fill(buf.begin() + static_cast<std::ptrdiff_t>(header + len),
                  buf.begin() + static_cast<std::ptrdiff_t>(header + plen), u8{0});
        store_le(buf, 0, static_cast<u8>(proto::MessageType::data), 4);
        store_le(buf, 4, k->remote_index, 4);
        store_le(buf, 8, counter, 8);
#if STYX_FAULT_POINTS
        if (null_aead) {
            std::ranges::fill(buf.subspan(header + plen).first<tag_size>(), u8{0});
        } else
#endif
        {
            crypto::aead_encrypt(k->send_key, counter, {}, buf.subspan(header, plen),
                                 buf.subspan(header + plen).first<tag_size>());
        }
        pkt.wire_len = static_cast<u32>(header + plen + tag_size);
    }
}

std::expected<RxPacket, RxDrop> SessionTable::prepare(std::span<u8> datagram, MonoTime now) noexcept
{
    STYX_ASSERT(in_rcu_read_section());
    // Step 2: a type-4 message of at least 32 bytes (the generated validator).
    auto const v = proto::DataView::parse(datagram);
    if (!v) {
        return std::unexpected(RxDrop::malformed);
    }
    // Step 3: the receiver index alone finds the keypair (invariant 2).
    u32 const index = v->receiver_index();
    auto const e = indices_->find(index);
    if (e.kind != IndexTable::Kind::keypair) {
        return std::unexpected(RxDrop::unknown_index);
    }
    Keypair* const k = slab_.at(e.value);
    if (k->local_index != index) {
        return std::unexpected(RxDrop::unknown_index);
    }
    // Step 4.
    if (now - k->created >= reject_after_ns) {
        return std::unexpected(RxDrop::expired);
    }
    // Step 5: read-only, so a forged counter costs no AEAD and changes nothing.
    u64 const counter = v->counter();
    if (!k->replay.may_accept(counter)) {
        return std::unexpected(RxDrop::replay);
    }
    return RxPacket{.keypair = k,
                    .counter = counter,
                    .plaintext = datagram.subspan(header, datagram.size() - header - tag_size)};
}

bool SessionTable::open(RxPacket const& packet) noexcept
{
    STYX_ASSERT(in_rcu_read_section());
    // Step 6: in place; a failure leaves the buffer unchanged (decision 0010).
    auto const body = packet.plaintext;
    auto const tag = std::span<u8>(body.data(), body.size() + tag_size).last<tag_size>();
#if STYX_FAULT_POINTS
    if (null_aead) {
        return std::ranges::all_of(tag, [](u8 b) { return b == 0; });
    }
#endif
    return crypto::aead_decrypt(packet.keypair->recv_key, packet.counter, {}, body, tag)
        .has_value();
}

std::expected<RxPacket, RxDrop> SessionTable::decrypt(std::span<u8> datagram, MonoTime now) noexcept
{
    auto rx = prepare(datagram, now);
    if (rx && !open(*rx)) {
        return std::unexpected(RxDrop::auth_failed);
    }
    return rx;
}

CommitResult SessionTable::commit(RxPacket const& packet, MonoTime now) noexcept
{
    STYX_ASSERT(in_rcu_read_section());
    Keypair* const k = packet.keypair;
    CommitResult r;
    r.peer = k->peer;
    // Step 7: authoritative, and only now, after authentication (invariant 3).
    if (!k->replay.check_and_set(packet.counter)) {
        r.reason = RxDrop::replay;
        return r;
    }
    // Steps 8 to 10.
    r.authenticated = true;
    r.promoted = promote(k);
    if (packet.counter >= k->recv_high) {
        k->recv_high = packet.counter + 1;
        r.endpoint_candidate = true;
    }
    // WireGuard's keep_key_fresh (receive.c): strictly older (decision 0031).
    r.rekey_wanted = k->we_initiated && now - k->created > receive_rekey_ns;
    // Step 11.
    if (packet.plaintext.empty()) {
        r.kind = CommitKind::keepalive;
        return r;
    }
    // Feature 6 §5: no source address, so no allowed-IPs check.
    if (packet.plaintext[0] == proto::ctl_marker) {
        r.kind = CommitKind::control;
        r.packet = packet.plaintext;
        return r;
    }
    // §1.5: the inner packet's own length; the padding is dropped.
    auto const inner = proto::InnerPacketView::parse(packet.plaintext);
    if (!inner) {
        r.reason = RxDrop::bad_inner_packet;
        return r;
    }
    // Step 12: cryptokey routing checks the inner *source* (§6.2: its best match is this peer).
    if (allowed_.lookup(inner->family(), inner->source()) != k->peer) {
        r.reason = RxDrop::not_allowed;
        return r;
    }
    // Step 13.
    r.kind = CommitKind::deliver;
    r.packet = inner->packet();
    return r;
}

} // namespace styx::session
