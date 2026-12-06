#include "styx/engine/worker.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/engine/config.hpp"
#include "styx/engine/inject.hpp" // IWYU pragma: keep (empty unless STYX_FAULT_POINTS)
#include "styx/engine/runtime.hpp"
#include "styx/engine/shared.hpp"
#include "styx/os/epoll.hpp"
#include "styx/os/thread.hpp"
#include "styx/os/tun.hpp"
#include "styx/os/udp.hpp"
#include "styx/proto/constants.hpp"
#include "styx/proto/messages.hpp"
#include "styx/rt/buffer_pool.hpp"
#include "styx/rt/clock.hpp"
#include "styx/rt/push_result.hpp"
#include "styx/session/rcu.hpp"
#include "styx/session/sessions.hpp"

#include <netinet/in.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/uio.h> // IWYU pragma: keep (struct iovec; tidy maps it to a glibc bits/ header)

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace styx::engine {
namespace {

using rt::BufId;
using rt::SizeClass;
using session::CommitKind;
using session::SendStatus;
using session::TxPacket;

constexpr usize batch = worker_batch;
constexpr u64 tag_udp = 0;
constexpr u64 tag_tun = 1;
constexpr u64 tag_bell = 2;
constexpr u32 no_peer = ~u32{0};
constexpr u32 none = ~u32{0}; // end of a staged list

// One datagram waiting in the send batch: 12 bytes, written once per
// packet. Every datagram starts at tx_offset in its buffer, and its
// destination is stored once per peer group in the worker's tx_dest_, so
// the entry names it by index (decision 0027). Keeping the address here
// instead of one pool lookup per send measured 11 cycles a packet slower.
struct TxEntry {
    BufId buf;
    u32 length = 0;
    u32 dest = 0; // index into tx_dest_
};

// A decrypted packet waiting for the TUN write: its buffer and where in it
// the packet is.
struct Delivery {
    BufId buf;
    std::span<u8 const> packet;
};
constexpr u32 tx_offset = rt::headroom - proto::data_header_size;
// A received datagram may fill the buffer after the headroom.
constexpr usize rx_room = rt::small_stride - rt::headroom;
constexpr u32 no_dest = ~u32{0};

// Packets held for a peer that has no usable keypair (§5.3): per peer a
// FIFO of at most max_staged_per_peer, oldest dropped first; per worker at
// most a quarter of the Small class. Lists of fixed-size entries, sized at
// startup.
class Staging {
public:
    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters): named at its one call
    Staging(usize peers, usize capacity)
        : entries_(capacity)
        , head_(peers, none)
        , tail_(peers, none)
        , count_(peers, 0)
        , next_peer_(peers, none)
        , drop_generation_(peers, 0)
    {
        for (usize i = 0; i < capacity; ++i) {
            entries_[i].next = i + 1 < capacity ? static_cast<u32>(i + 1) : none;
        }
        free_ = capacity > 0 ? 0 : none;
    }

    struct Entry {
        BufId buf;
        u32 length = 0;
        u32 next = none;
    };

    [[nodiscard]] bool empty(u32 peer) const noexcept { return count_[peer] == 0; }
    [[nodiscard]] u32 count(u32 peer) const noexcept { return count_[peer]; }
    [[nodiscard]] u32 first_peer() const noexcept { return peers_head_; }
    [[nodiscard]] u32 next_peer(u32 peer) const noexcept { return next_peer_[peer]; }
    [[nodiscard]] u32& drop_generation(u32 peer) noexcept { return drop_generation_[peer]; }

    // Adds a packet; returns a buffer that had to be dropped to make room,
    // if any (the peer's oldest, or this one when the worker is full and
    // the peer has nothing staged).
    [[nodiscard]] std::optional<BufId> push(u32 peer, BufId buf, u32 length) noexcept
    {
        std::optional<BufId> dropped;
        if (count_[peer] >= max_staged_per_peer || (free_ == none && count_[peer] > 0)) {
            dropped = pop(peer).buf;
        } else if (free_ == none) {
            return buf;
        }
        u32 const e = free_;
        free_ = entries_[e].next;
        entries_[e] = Entry{.buf = buf, .length = length, .next = none};
        if (count_[peer] == 0) {
            head_[peer] = e;
            // Onto the list of peers with staged packets.
            next_peer_[peer] = peers_head_;
            peers_head_ = peer;
        } else {
            entries_[tail_[peer]].next = e;
        }
        tail_[peer] = e;
        ++count_[peer];
        return dropped;
    }

    [[nodiscard]] Entry const& front(u32 peer) const noexcept { return entries_[head_[peer]]; }
    // The i-th staged packet of `peer` (from the front), walking the list.
    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters): a peer id and a position
    [[nodiscard]] Entry const& at(u32 peer, usize i) const noexcept
    {
        u32 e = head_[peer];
        for (usize k = 0; k < i; ++k) {
            e = entries_[e].next;
        }
        return entries_[e];
    }

    Entry pop(u32 peer) noexcept
    {
        STYX_ASSERT(count_[peer] > 0);
        u32 const e = head_[peer];
        Entry const out = entries_[e];
        head_[peer] = out.next;
        entries_[e].next = free_;
        free_ = e;
        if (--count_[peer] == 0) {
            unlist(peer);
        }
        return out;
    }

private:
    void unlist(u32 peer) noexcept
    {
        u32* link = &peers_head_;
        while (*link != peer) {
            STYX_ASSERT(*link != none);
            link = &next_peer_[*link];
        }
        *link = next_peer_[peer];
        next_peer_[peer] = none;
    }

    std::vector<Entry> entries_;
    std::vector<u32> head_;
    std::vector<u32> tail_;
    std::vector<u32> count_;
    std::vector<u32> next_peer_; // the list of peers with staged packets
    std::vector<u32> drop_generation_;
    u32 peers_head_ = none;
    u32 free_ = none;
};

class Worker {
public:
    ~Worker() = default;
    Worker(Worker const&) = delete;
    Worker& operator=(Worker const&) = delete;
    Worker(Worker&&) = delete;
    Worker& operator=(Worker&&) = delete;

    Worker(Runtime& r, WorkerSlot& slot, rt::BufferPool pool, os::Epoll epoll)
        : rt_(r)
        , slot_(slot)
        , pool_(std::move(pool))
        , epoll_(std::move(epoll))
        , staging_(r.peers->size(), std::max<usize>(1, r.pool_small / 4))
    {
        // The batch headers' fixed fields, set once (decision 0027): per
        // packet only the buffer address, and on receive the name length
        // the kernel overwrites, are written. The kernel writes msg_len and
        // msg_flags back, and reads msg_iov, msg_name and the lengths.
        for (usize k = 0; k < batch; ++k) {
            msghdr& h = rx_msg_.at(k).msg_hdr;
            h.msg_name = &rx_addr_.at(k);
            h.msg_iov = &rx_iov_.at(k);
            h.msg_iovlen = 1;
            rx_iov_.at(k).iov_len = rx_room;
        }
        for (usize i = 0; i < tx_msg_.size(); ++i) {
            msghdr& h = tx_msg_.at(i).msg_hdr;
            h.msg_namelen = sizeof(sockaddr_in6);
            h.msg_iov = &tx_iov_.at(i);
            h.msg_iovlen = 1;
        }
    }

    [[nodiscard]] bool add_sources() noexcept
    {
        slot_.heartbeat.udp_interest.store(udp_events_, std::memory_order_relaxed);
        slot_.heartbeat.tun_interest.store(tun_events_, std::memory_order_relaxed);
        return epoll_.add(slot_.udp.get(), udp_events_, tag_udp).has_value() &&
               epoll_.add(slot_.tun.get(), tun_events_, tag_tun).has_value() &&
               epoll_.add(slot_.doorbell.fd(), EPOLLIN, tag_bell).has_value();
    }

    void loop() noexcept
    {
        std::array<epoll_event, 4> ev{};
        while (!rt_.stopping.load(std::memory_order_acquire)) {
            auto const n = epoll_.wait(ev, wait_timeout_ms());
            STYX_ASSERT(n.has_value());
            bool udp_in = false;
            bool udp_out = false;
            bool tun_in = false;
            bool bell = false;
            for (usize i = 0; i < *n; ++i) {
                u64 const tag = ev.at(i).data.u64; // NOLINT(*-union-access): the epoll API
                u32 const events = ev.at(i).events;
                udp_in = udp_in || (tag == tag_udp && (events & EPOLLIN) != 0);
                udp_out = udp_out || (tag == tag_udp && (events & EPOLLOUT) != 0);
                tun_in = tun_in || tag == tag_tun;
                bell = bell || tag == tag_bell;
            }
            if (rt_.stopping.load(std::memory_order_acquire)) {
                break;
            }
#if STYX_FAULT_POINTS
            worker_fault_point(slot_.id);
#endif
            now_ = rt::clock_now();
            {
                session::RcuReadLock const lock;
                endpoint_cache_peer_ = no_peer;
                if (udp_out) {
                    flush_sends();
                }
                serve(udp_in && !udp_paused_, tun_in && !tun_paused_ && tx_n_ == 0);
                flush_tun();
                flush_sends();
                if (bell) {
                    (void)slot_.doorbell.drain();
                    retry_staged();
                    flush_sends();
                }
            }
            update_interest();
            slot_.heartbeat.beats.add();
        }
    }

private:
    WorkerCounters& counters() noexcept { return slot_.counters; }
    [[nodiscard]] PeerTable& peers() const noexcept { return *rt_.peers; }
    [[nodiscard]] session::SessionTable& sessions() const noexcept { return *rt_.sessions; }

    // §6: no timeout. Debug builds wake once a second while a source is
    // paused, to catch a pool leak (§5.3).
    [[nodiscard]] int wait_timeout_ms() const noexcept
    {
#if STYX_POOL_CHECKS
        constexpr int leak_check_ms = 1000;
        if (udp_paused_ || tun_paused_) {
            return leak_check_ms;
        }
#endif
        return -1;
    }

    // Serve ready sources round robin, at most `batch` packets in all.
    void serve(bool udp, bool tun) noexcept
    {
        usize budget = batch;
        constexpr usize slice = batch / 2;
        while (budget > 0 && (udp || tun)) {
            if (udp) {
                usize const got = serve_udp(std::min(budget, slice), udp);
                budget -= got;
            }
            if (tun && budget > 0) {
                usize const got = serve_tun(std::min(budget, slice), tun);
                budget -= got;
            }
        }
    }

    // --- receive (§6 UDP) -----------------------------------------------

    usize serve_udp(usize want, bool& more) noexcept
    {
        usize k = 0;
        for (; k < want; ++k) {
            auto const b = pool_.alloc_bytes(SizeClass::small);
            if (!b) {
                break;
            }
            rx_buf_.at(k) = b->id;
            rx_iov_.at(k).iov_base = b->bytes.subspan(rt::headroom, rx_room).data();
            rx_msg_.at(k).msg_hdr.msg_namelen = sizeof(sockaddr_in6);
        }
        if (k == 0) {
            pause_udp();
            more = false;
            return 0;
        }
        auto const n = os::recv_batch(slot_.udp.get(), std::span(rx_msg_).first(k));
        usize const got = n.value_or(0);
        for (usize i = 0; i < got; ++i) {
            on_datagram(i);
        }
        for (usize i = got; i < k; ++i) {
            pool_.free(rx_buf_.at(i));
        }
        if (got < k) {
            more = false;
        }
        return got;
    }

    void on_datagram(usize i) noexcept
    {
        BufId const b = rx_buf_.at(i);
        mmsghdr const& m = rx_msg_.at(i);
        if ((m.msg_hdr.msg_flags & MSG_TRUNC) != 0) {
            counters().malformed.add();
            pool_.free(b);
            return;
        }
        std::span<u8> const d(static_cast<u8*>(rx_iov_.at(i).iov_base), m.msg_len);
        auto const type = proto::classify(d);
        if (!type) {
            counters().malformed.add();
            pool_.free(b);
            return;
        }
        if (*type != proto::MessageType::data) {
            to_handshake(d, rx_addr_.at(i));
            pool_.free(b);
            return;
        }
        on_data(b, d, rx_addr_.at(i));
    }

    void to_handshake(std::span<u8 const> d, sockaddr_in6 const& from) noexcept
    {
        HandshakeJob job;
        if (d.size() > job.bytes.size()) {
            counters().malformed.add();
            return;
        }
        job.source = from;
        job.arrival_ns = now_.ns;
        job.length = static_cast<u16>(d.size());
        job.worker = static_cast<u8>(slot_.id);
        std::memcpy(job.bytes.data(), d.data(), d.size());
        auto const r = rt_.handshake_jobs->try_push_notify(job);
        if (r == rt::PushResult::full) {
            counters().handshake_ring_full.add();
            return;
        }
        counters().handshake_jobs.add();
        if (r == rt::PushResult::pushed_wake) {
            rt_.handshake_bell->ring();
        }
    }

    void on_data(BufId b, std::span<u8> d, sockaddr_in6 const& from) noexcept
    {
        auto const rx = sessions().decrypt(d, now_);
        if (!rx) {
            counters().rx_drop.at(static_cast<usize>(rx.error())).add();
            pool_.free(b);
            return;
        }
        PeerId const peer = rx->keypair->peer;
        // §3: commit() runs only on the peer's owner. Steering makes this
        // hold; a packet that arrives elsewhere is dropped, never committed.
        if (peers().immutable(peer).owner != slot_.id) {
            counters().misrouted.add();
            pool_.free(b);
            return;
        }
        auto const c = sessions().commit(*rx, now_);
        PeerActivity& act = peers().activity(peer);
        u32 const tick = tick_of(now_);
        if (c.authenticated) {
            touch(act, act.last_rx, tick, peer, lifecycle::wake_rx);
        }
        if (c.endpoint_candidate) {
            roam(peer, from);
        }
        if (c.rekey_wanted) {
            want_handshake(peer, WantReason::rekey_on_receive);
        }
        if (c.promoted) {
            on_promoted(peer);
        }
        switch (c.kind) {
        case CommitKind::deliver: {
            touch(act, act.last_data_rx, tick, peer, lifecycle::wake_rx);
            counters().rx_data.add();
            deliver_.at(deliver_n_++) = Delivery{.buf = b, .packet = c.packet};
            return;
        }
        case CommitKind::keepalive:
            counters().rx_keepalive.add();
            break;
        case CommitKind::drop:
            counters().rx_drop.at(static_cast<usize>(c.reason)).add();
            break;
        }
        pool_.free(b);
    }

    // §6.1 step 10, the roaming rule: only the owner writes the endpoint.
    // Runs for nearly every packet received in order, so it compares with
    // the per-wakeup cache instead of a seqlock load per packet (decision
    // 0027). After startup this thread is the endpoint's only writer, so
    // the cached value is the live one.
    void roam(PeerId peer, sockaddr_in6 const& from) noexcept
    {
        sockaddr_in6 const& old = cached_endpoint(peer);
        if (old.sin6_port == from.sin6_port &&
            std::memcmp(&old.sin6_addr, &from.sin6_addr, sizeof from.sin6_addr) == 0 &&
            old.sin6_family == from.sin6_family) {
            return;
        }
        sockaddr_in6 clean{};
        clean.sin6_family = AF_INET6;
        clean.sin6_port = from.sin6_port;
        clean.sin6_addr = from.sin6_addr;
        clean.sin6_scope_id = from.sin6_scope_id;
        peers().endpoint(peer).store(clean);
        endpoint_cache_ = clean; // cached_endpoint() made this peer's the cached one
        event(WorkerEventKind::endpoint_changed, peer, 0);
    }

    void on_promoted(PeerId peer) noexcept
    {
        // Other workers may hold staged packets for this peer: they retry
        // on their doorbell.
        for (auto const& w : rt_.worker_slots) {
            if (w->id != slot_.id) {
                w->doorbell.ring();
            }
        }
        promoted_pending_ = true;
        event(WorkerEventKind::promoted, peer, 0);
    }

    void flush_tun() noexcept
    {
        for (usize i = 0; i < deliver_n_; ++i) {
            Delivery const& d = deliver_.at(i);
            auto const w = os::write_packet(slot_.tun.get(), d.packet);
            if (!w || !*w) {
                counters().tun_write_drop.add();
            }
            pool_.free(d.buf);
        }
        deliver_n_ = 0;
        if (promoted_pending_) {
            promoted_pending_ = false;
            retry_staged();
        }
    }

    // --- send (§6 TUN) ---------------------------------------------------

    usize serve_tun(usize want, bool& more) noexcept
    {
        usize n = 0;    // packets kept for sending
        usize read = 0; // packets taken from the queue
        for (; read < want; ++read) {
            auto const b = pool_.alloc_bytes(SizeClass::small);
            if (!b) {
                pause_tun();
                more = false;
                break;
            }
            // Room for the 16-byte header before the packet and the padding
            // and tag after it (§5.1): read at most max_mtu + 1 bytes, so a
            // packet over the MTU is seen and dropped.
            std::span<u8> const room = b->bytes.subspan(rt::headroom, max_mtu + 1);
            auto const len = os::read_packet(slot_.tun.get(), room);
            if (!len || *len == 0) {
                pool_.free(b->id);
                more = false;
                break;
            }
            if (*len > rt_.mtu) {
                counters().malformed.add();
                pool_.free(b->id);
                continue;
            }
            tun_buf_.at(n) = b->id;
            tun_data_.at(n) = b->bytes.data();
            tun_len_.at(n) = static_cast<u32>(*len);
            ++n;
        }
        route_and_send(n);
        return read;
    }

    // Groups the packets read by peer, preserving order within a peer, and
    // encrypts each group with one call (one counter reservation per batch,
    // feature 1 §5).
    void route_and_send(usize n) noexcept
    {
        for (usize i = 0; i < n; ++i) {
            std::span<u8 const> const pkt(tun_data_.at(i) + rt::headroom, tun_len_.at(i));
            tun_peer_.at(i) = no_peer;
            auto const view = proto::InnerPacketView::parse(pkt);
            if (!view) {
                counters().malformed.add();
                continue;
            }
            auto const peer = rt_.routes.lookup(view->family(), view->destination());
            if (!peer) {
                counters().no_route.add();
                continue;
            }
            tun_peer_.at(i) = static_cast<u32>(*peer);
        }
        constexpr u32 taken = no_peer - 1;
        for (usize i = 0; i < n; ++i) {
            u32 const peer = tun_peer_.at(i);
            if (peer == taken) {
                continue;
            }
            if (peer == no_peer) {
                pool_.free(tun_buf_.at(i));
                continue;
            }
            usize group = 0;
            for (usize j = i; j < n; ++j) {
                if (tun_peer_.at(j) == peer) {
                    group_.at(group++) = j;
                    tun_peer_.at(j) = taken;
                }
            }
            send_group(PeerId{peer}, group);
        }
    }

    // Encrypts and queues group_[0, count) of tun_buf_ for `peer`, or
    // stages them when no keypair can send.
    void send_group(PeerId peer, usize count) noexcept
    {
        auto const to = endpoint_of(peer);
        if (!to) {
            counters().no_endpoint.add(count);
            for (usize k = 0; k < count; ++k) {
                pool_.free(tun_buf_.at(group_.at(k)));
            }
            return;
        }
        if (!staging_.empty(static_cast<u32>(peer))) {
            send_staged(peer); // packets staged earlier go first
        }
        if (!staging_.empty(static_cast<u32>(peer))) {
            stage_group(peer, count);
            return;
        }
        for (usize k = 0; k < count; ++k) {
            usize const i = group_.at(k);
            tx_pkt_.at(k) = tx_packet(std::span(tun_data_.at(i), rt::small_stride), tun_len_.at(i));
        }
        if (!encrypt_and_queue(peer, *to, count,
                               [&](usize k) { return tun_buf_.at(group_.at(k)); })) {
            stage_group(peer, count);
        }
    }

    // No keypair can send group_[0, count): stage the packets and ask for
    // a handshake, or, for a disabled peer, drop them (feature 3 §6.6;
    // checked only here, off the path of packets that have a keypair).
    void stage_group(PeerId peer, usize count) noexcept
    {
        if (peers().control(peer).enabled.load(std::memory_order_relaxed) == 0) {
            counters().disabled_drop.add(count);
            for (usize k = 0; k < count; ++k) {
                pool_.free(tun_buf_.at(group_.at(k)));
            }
            return;
        }
        for (usize k = 0; k < count; ++k) {
            stage(peer, tun_buf_.at(group_.at(k)), tun_len_.at(group_.at(k)));
        }
        want_handshake(peer, WantReason::staged);
    }

    // `buffer` is the packet's whole buffer (pool bytes()).
    [[nodiscard]] static TxPacket tx_packet(std::span<u8> buffer, u32 len) noexcept
    {
        return TxPacket{.buffer =
                            buffer.subspan(tx_offset, session::SessionTable::tx_buffer_size(len)),
                        .inner_len = len,
                        .wire_len = 0};
    }

    // Encrypts tx_pkt_[0, count) for `peer` and moves them to the send
    // batch. False (nothing changed) when no keypair can send.
    template <typename BufOf>
    bool encrypt_and_queue(PeerId peer, sockaddr_in6 const& to, usize count, BufOf buf_of) noexcept
    {
        auto const r = sessions().encrypt(peer, std::span(tx_pkt_).first(count), rt_.mtu, now_);
        if (r.status != SendStatus::ok) {
            return false;
        }
        PeerActivity& act = peers().activity(peer);
        u32 const tick = tick_of(now_);
        store_tick(act.last_tx, tick);
        if (act.last_data_tx.load(std::memory_order_relaxed) != tick) {
            // Feature 3 §3.2: the first data sent since the last receive.
            // Stored before tx_data, which publishes it (seq_cst in touch).
            if (!tick_after(act.tx_first_since_rx.load(std::memory_order_relaxed),
                            act.last_rx.load(std::memory_order_relaxed))) {
                act.tx_first_since_rx.store(tick, std::memory_order_relaxed);
            }
            touch(act, act.last_data_tx, tick, peer, lifecycle::wake_tx);
        }
        counters().tx_data.add(count);
        u32 dest = no_dest; // added with the first packet that fits
        for (usize k = 0; k < count; ++k) {
            if (tx_n_ == tx_.size()) {
                flush_sends();
                dest = no_dest; // a flush that empties tx_ also empties tx_dest_
            }
            if (tx_n_ == tx_.size()) {
                // The socket is full (§5.3): drop what does not fit; the
                // tail already queued is kept.
                counters().udp_send_error.add();
                pool_.free(buf_of(k));
                continue;
            }
            if (dest == no_dest) {
                dest = add_dest(to);
            }
            tx_.at(tx_n_++) =
                TxEntry{.buf = buf_of(k), .length = tx_pkt_.at(k).wire_len, .dest = dest};
        }
        if (r.rekey_wanted) {
            want_handshake(peer, WantReason::rekey_on_send);
        }
        return true;
    }

    // Stores a destination for the entries about to be queued; returns its
    // index. Each destination has at least one queued entry (it is added
    // only with one), entries are sent from the front, and each entry's
    // dest is at least the one before it. So the live destinations are
    // [tx_[0].dest, tx_dest_n_), no more than tx_n_ of them, and dropping
    // the dead ones always makes room for another while tx_ has room.
    [[nodiscard]] u32 add_dest(sockaddr_in6 const& to) noexcept
    {
        if (tx_dest_n_ == tx_dest_.size()) {
            u32 const base = tx_n_ > 0 ? tx_.at(0).dest : static_cast<u32>(tx_dest_n_);
            for (usize d = base; d < tx_dest_n_; ++d) {
                tx_dest_.at(d - base) = tx_dest_.at(d);
            }
            tx_dest_n_ -= base;
            for (usize i = 0; i < tx_n_; ++i) {
                tx_.at(i).dest -= base;
            }
            STYX_ASSERT(tx_dest_n_ < tx_dest_.size());
        }
        tx_dest_.at(tx_dest_n_) = to;
        return static_cast<u32>(tx_dest_n_++);
    }

    [[nodiscard]] std::optional<sockaddr_in6> endpoint_of(PeerId peer) noexcept
    {
        sockaddr_in6 const& ep = cached_endpoint(peer);
        if (ep.sin6_family == 0) {
            return std::nullopt;
        }
        return ep;
    }

    // The peer's endpoint as of this wakeup: one seqlock read per peer per
    // wakeup (§7.1), shared by sending and the roaming check.
    [[nodiscard]] sockaddr_in6 const& cached_endpoint(PeerId peer) noexcept
    {
        if (endpoint_cache_peer_ != static_cast<u32>(peer)) {
            endpoint_cache_ = peers().endpoint(peer).load();
            endpoint_cache_peer_ = static_cast<u32>(peer);
        }
        return endpoint_cache_;
    }

    void stage(PeerId peer, BufId b, u32 len) noexcept
    {
        auto const p = static_cast<u32>(peer);
        if (staging_.empty(p)) {
            staging_.drop_generation(p) =
                peers().control(peer).staged_gen.load(std::memory_order_relaxed);
        }
        counters().staged.add();
        if (auto const dropped = staging_.push(p, b, len)) {
            counters().staged_dropped.add();
            pool_.free(*dropped);
        }
    }

    // On the doorbell or a promotion: drop what control asked to drop, and
    // send what a new keypair can now carry.
    void retry_staged() noexcept
    {
        u32 p = staging_.first_peer();
        while (p != none) {
            u32 const next = staging_.next_peer(p);
            PeerId const peer{p};
            u32 const gen = peers().control(peer).staged_gen.load(std::memory_order_relaxed);
            if (gen != staging_.drop_generation(p)) {
                while (!staging_.empty(p)) {
                    counters().staged_dropped.add();
                    pool_.free(staging_.pop(p).buf);
                }
            } else {
                send_staged(peer);
            }
            p = next;
        }
    }

    void send_staged(PeerId peer) noexcept
    {
        auto const p = static_cast<u32>(peer);
        auto const to = endpoint_of(peer);
        if (!to) {
            return;
        }
        while (!staging_.empty(p) && tx_n_ < tx_.size()) {
            auto const count = std::min<usize>({staging_.count(p), batch, tx_.size() - tx_n_});
            for (usize k = 0; k < count; ++k) {
                Staging::Entry const& e = staging_.at(p, k);
                tx_pkt_.at(k) = tx_packet(pool_.bytes(e.buf), e.length);
                staged_buf_.at(k) = e.buf;
            }
            if (!encrypt_and_queue(peer, *to, count, [&](usize k) { return staged_buf_.at(k); })) {
                return;
            }
            for (usize k = 0; k < count; ++k) {
                (void)staging_.pop(p);
            }
        }
    }

    void flush_sends() noexcept
    {
        while (tx_n_ > 0) {
            for (usize i = 0; i < tx_n_; ++i) {
                TxEntry const& e = tx_.at(i);
                tx_iov_.at(i).iov_base = pool_.bytes(e.buf).data() + tx_offset;
                tx_iov_.at(i).iov_len = e.length;
                tx_msg_.at(i).msg_hdr.msg_name = &tx_dest_.at(e.dest);
            }
            auto const sent = os::send_batch(slot_.udp.get(), std::span(tx_msg_).first(tx_n_));
            usize done = 0;
            if (!sent) {
                // The first message failed (no route, ...): drop it.
                counters().udp_send_error.add();
                done = 1;
            } else if (*sent == 0) {
                want_writable_ = true; // §5.3: keep the tail, wait for EPOLLOUT
                counters().send_blocked.add();
                return;
            } else {
                done = *sent;
            }
            for (usize i = 0; i < done; ++i) {
                pool_.free(tx_.at(i).buf);
            }
            for (usize i = done; i < tx_n_; ++i) {
                tx_.at(i - done) = tx_.at(i);
            }
            tx_n_ -= done;
        }
        tx_dest_n_ = 0;
        want_writable_ = false;
    }

    // --- rare events to control -------------------------------------------

    // Feature 3 §6.2: stores a changed activity tick, then takes the wake
    // bit for it if control asked for one. Both sides store, then load the
    // other side's variable, so both use seq_cst (no fences: TSan).
    void touch(PeerActivity& act, std::atomic<u32>& field, u32 tick, PeerId peer,
               u8 bit) noexcept
    {
        if (field.load(std::memory_order_relaxed) == tick) {
            return;
        }
        field.store(tick, std::memory_order_seq_cst);
        std::atomic<u8>& wake = act.wake;
        if ((wake.load(std::memory_order_seq_cst) & bit) == 0 ||
            (wake.fetch_and(static_cast<u8>(~bit), std::memory_order_seq_cst) & bit) == 0) {
            return;
        }
        // An edge is not raised again by the next packet: if the ring is
        // full, give the bit back so the next tick change retries.
        if (!event(WorkerEventKind::activity, peer, bit)) {
            wake.fetch_or(bit, std::memory_order_seq_cst);
        }
    }

    void want_handshake(PeerId peer, WantReason why) noexcept
    {
        std::atomic<u8>& flag = peers().activity(peer).handshake_wanted;
        // A plain load first: no read-modify-write while the flag is set.
        if (flag.load(std::memory_order_relaxed) != 0 ||
            flag.exchange(1, std::memory_order_relaxed) != 0) {
            return;
        }
        if (!event(WorkerEventKind::handshake_wanted, peer, static_cast<u8>(why))) {
            flag.store(0, std::memory_order_relaxed); // raised again by the next packet
        }
    }

    bool event(WorkerEventKind kind, PeerId peer, u8 detail) noexcept
    {
        auto const r = slot_.events.try_push_notify(
            WorkerEvent{.kind = kind, .detail = detail, .peer = static_cast<u32>(peer)});
        if (r == rt::PushResult::full) {
            counters().events_dropped.add();
            return false;
        }
        if (r == rt::PushResult::pushed_wake) {
            rt_.control_bell->ring();
        }
        return true;
    }

    // --- backpressure (§5.3) ------------------------------------------------

    void pause_udp() noexcept
    {
        if (!udp_paused_) {
            udp_paused_ = true;
            counters().pool_exhausted.add();
            (void)event(WorkerEventKind::pool_exhausted, PeerId{0}, 0);
        }
    }
    void pause_tun() noexcept
    {
        if (!tun_paused_) {
            tun_paused_ = true;
            counters().pool_exhausted.add();
            (void)event(WorkerEventKind::pool_exhausted, PeerId{0}, 0);
        }
    }

    // Applies the interest changes the wakeup decided: EPOLLOUT while a
    // send tail waits; sources paused for want of buffers come back once
    // buffers have returned.
    void update_interest() noexcept
    {
        if (pool_.available(SizeClass::small) > 0) {
            udp_paused_ = false;
            tun_paused_ = false;
        }
        u32 const udp_events =
            (udp_paused_ ? 0U : u32{EPOLLIN}) | (want_writable_ ? u32{EPOLLOUT} : 0U);
        if (udp_events != udp_events_) {
            STYX_ASSERT(epoll_.modify(slot_.udp.get(), udp_events, tag_udp).has_value());
            udp_events_ = udp_events;
            slot_.heartbeat.udp_interest.store(udp_events, std::memory_order_relaxed);
        }
        // TUN is not read while a send tail waits (§5.3) or while paused.
        u32 const tun_events = tun_paused_ || want_writable_ ? 0U : u32{EPOLLIN};
        if (tun_events != tun_events_) {
            STYX_ASSERT(epoll_.modify(slot_.tun.get(), tun_events, tag_tun).has_value());
            tun_events_ = tun_events;
            slot_.heartbeat.tun_interest.store(tun_events, std::memory_order_relaxed);
        }
#if STYX_POOL_CHECKS
        // §5.3: in debug builds a source paused for 1 s with no buffer
        // returned is a leak.
        if (udp_paused_ || tun_paused_) {
            if (paused_since_ns_ == 0) {
                paused_since_ns_ = now_.ns;
            }
            STYX_ASSERT(now_.ns - paused_since_ns_ < ns_per_s);
        } else {
            paused_since_ns_ = 0;
        }
#endif
    }

    Runtime& rt_;
    WorkerSlot& slot_;
    rt::BufferPool pool_;
    os::Epoll epoll_;
    Staging staging_;
    MonoTime now_{};

    // Receive scratch.
    std::array<mmsghdr, batch> rx_msg_{};
    std::array<iovec, batch> rx_iov_{}; // NOLINT(misc-include-cleaner): see the include
    std::array<sockaddr_in6, batch> rx_addr_{};
    std::array<BufId, batch> rx_buf_{};
    std::array<Delivery, batch> deliver_{};
    usize deliver_n_ = 0;
    bool promoted_pending_ = false;

    // Send scratch.
    std::array<BufId, batch> tun_buf_{};
    std::array<u8*, batch> tun_data_{}; // each tun_buf_'s bytes()
    std::array<u32, batch> tun_len_{};
    std::array<u32, batch> tun_peer_{};
    std::array<usize, batch> group_{};
    std::array<TxPacket, batch> tx_pkt_{};
    std::array<BufId, batch> staged_buf_{};
    std::array<TxEntry, 2 * batch> tx_{};
    std::array<mmsghdr, 2 * batch> tx_msg_{};
    std::array<iovec, 2 * batch> tx_iov_{}; // NOLINT(misc-include-cleaner): see the include
    usize tx_n_ = 0;
    std::array<sockaddr_in6, 2 * batch> tx_dest_{}; // the destinations tx_ entries name
    usize tx_dest_n_ = 0;
    bool want_writable_ = false;
    sockaddr_in6 endpoint_cache_{};
    u32 endpoint_cache_peer_ = no_peer;

    bool udp_paused_ = false;
    bool tun_paused_ = false;
#if STYX_POOL_CHECKS
    i64 paused_since_ns_ = 0; // the §5.3 leak check, checked builds only
#endif
    u32 udp_events_ = EPOLLIN;
    u32 tun_events_ = EPOLLIN;
};

} // namespace

void run_worker(Runtime& r, u32 id) noexcept
{
    WorkerSlot& slot = r.worker(id);
    // "styx-w<id>" (id < 64: at most 2 digits).
    constexpr std::string_view prefix = "styx-w";
    std::array<char, 16> name{};
    std::ranges::copy(prefix, name.begin());
    std::to_chars(name.data() + prefix.size(), name.data() + name.size() - 1, id);
    session::RcuThread const rcu;
    std::unique_ptr<Worker> worker;
    {
        bool ok = os::set_thread_name(name.data()).has_value();
        auto pool = rt::BufferPool::create(
            id, rt::PoolConfig{.small_count = r.pool_small, .large_count = r.pool_large});
        auto epoll = os::Epoll::create();
        ok = ok && pool.has_value() && epoll.has_value();
        if (ok) {
            worker = std::make_unique<Worker>(r, slot, std::move(*pool), std::move(*epoll));
            ok = worker->add_sources();
        }
        if (!ok) {
            r.start_failed.store(true, std::memory_order_release);
        }
        r.ready_threads.fetch_add(1, std::memory_order_release);
        r.control_bell->ring();
        if (!ok) {
            return;
        }
    }
    worker->loop();
    // §1: a worker returns only when the engine stops.
    STYX_ASSERT(r.stopping.load(std::memory_order_acquire));
}

} // namespace styx::engine
