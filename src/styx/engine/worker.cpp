#include "styx/engine/worker.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/aead.hpp"
#include "styx/engine/config.hpp"
#include "styx/engine/inject.hpp" // IWYU pragma: keep (empty unless STYX_FAULT_POINTS)
#include "styx/engine/runtime.hpp"
#include "styx/engine/rx_pipeline.hpp"
#include "styx/engine/shared.hpp"
#include "styx/engine/tx_pipeline.hpp"
#include "styx/engine/wake.hpp"
#include "styx/engine/ws_deque.hpp"
#include "styx/io/coalescer.hpp"
#include "styx/io/csum.hpp"
#include "styx/io/headers.hpp"
#include "styx/io/ptb.hpp"
#include "styx/io/segmenter.hpp"
#include "styx/lifecycle/automaton.hpp"
#include "styx/os/epoll.hpp"
#include "styx/os/error.hpp"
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
#include <cerrno>
#include <charconv>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace styx::engine {

#if STYX_FAULT_POINTS
bool steal_always = false; // NOLINT(*-avoid-non-const-global-variables): test switch
#endif

namespace {

using rt::BufId;
using rt::SizeClass;
using session::CommitKind;
using session::TxPacket;

constexpr usize batch = worker_batch;
constexpr u64 tag_udp = 0;
constexpr u64 tag_tun = 1;
constexpr u64 tag_bell = 2;
constexpr u32 no_peer = ~u32{0};
constexpr u32 none = ~u32{0}; // end of a staged list
constexpr u32 no_slot = ~u32{0};
constexpr i64 peer_wait_ns = 50'000; // a peer at its slot share waits this long (0058)
constexpr usize steal_burst_max = 8; // jobs a helper takes before serving its own sources
// Feature 6 §4: the DF bit in byte 6 of an IPv4 header; PTBs per worker,
// one per 10 ms with a burst of 20.
constexpr u8 ipv4_df_byte = 0x40;
constexpr usize ipv6_min_mtu = 1280;
constexpr i64 ptb_interval_ns = 10 * ns_per_ms;
constexpr u32 ptb_burst = 20;

// Feature 5 §3, §4: J_min and T, or StealAlways's 1 and 0 (testhooks).
[[nodiscard]] usize job_min() noexcept
{
#if STYX_FAULT_POINTS
    if (steal_always) {
        return 1;
    }
#endif
    return rx_job_min;
}
[[nodiscard]] usize waiting_max() noexcept
{
#if STYX_FAULT_POINTS
    if (steal_always) {
        return 0;
    }
#endif
    return rx_waiting_max;
}
[[nodiscard]] bool forced_pipeline() noexcept
{
#if STYX_FAULT_POINTS
    return steal_always;
#else
    return false;
#endif
}

// One datagram waiting in the send batch: 12 bytes, written once per
// packet. Every datagram starts at tx_offset in its buffer, and its
// destination is stored once per peer group in the worker's tx_dest_, so
// the entry names it by index (decision 0027). Keeping the address here
// instead of one pool lookup per send measured 11 cycles a packet slower.
struct TxEntry {
    BufId buf;
    u32 length = 0;
    u32 dest = 0;   // index into tx_dest_
    u32 offset = 0; // where the datagram (or GSO message) starts in the buffer
    u16 gso = 0;    // Feature 4 §2.2: UDP_SEGMENT size; 0 for one datagram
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

// Feature 4: the largest UDP_SEGMENT message and segment count (0038 D4).
constexpr usize gso_max_bytes = 65507;
constexpr usize gso_max_segments = 64;
static_assert(gso_max_segments <= tx_job_max && batch <= tx_job_max, "a send job holds either");
static_assert(tx_slots == rx_slots, "one per-peer slot share for both tables (0060)");
// Where a TUN read with the virtio-net header starts in a Large buffer: the
// inner packet then sits at the headroom, like a Small buffer's.
constexpr usize vnet_read_at = rt::headroom - io::vnet::size;
constexpr usize max_superpacket = io::max_ip_len;
// Feature 4 §4.1: receives per recvmmsg with GRO on, each armed with a
// Small buffer plus a Large one for the rest of a 64 KiB batch.
constexpr usize gro_batch = 8;
constexpr usize gro_room = io::max_ip_len; // a GRO batch's largest UDP payload

// Feature 4 §4.2: the coalescer's writes, each one writev to the TUN queue
// behind its virtio-net header.
class TunSink final : public io::CoalescerSink {
public:
    TunSink(int fd, WorkerCounters& c) noexcept
        : fd_(fd)
        , c_(c)
    {
    }

    void write(io::VnetHdr const& vh, std::span<std::span<u8 const> const> pieces) noexcept override
    {
        STYX_ASSERT(pieces.size() < iov_.size());
        io::write_vnet_hdr(hdr_, vh);
        iov_.at(0) = iovec{.iov_base = hdr_.data(), // NOLINT(misc-include-cleaner): see the include
                           .iov_len = hdr_.size()};
        usize n = 1;
        for (auto const p : pieces) {
            // writev takes iovec, which is not const-qualified; it only reads.
            iov_.at(n++) = iovec{.iov_base = const_cast<u8*>(p.data()), // NOLINT(*-const-cast)
                                 .iov_len = p.size()};
        }
        auto const w = os::write_packetv(fd_, std::span(iov_).first(n));
        if (!w || !*w) {
            c_.tun_write_drop.add();
            return;
        }
        c_.tun_writes.add();
#if STYX_FAULT_POINTS
        tun_fault_point(pieces);
#endif
        if (pieces.size() > 1) {
            c_.tun_coalesced.add();
        }
    }

private:
    int fd_;
    WorkerCounters& c_;
    std::array<u8, io::vnet::size> hdr_{};
    std::array<iovec, io::Coalescer::segment_cap + 2> iov_{}; // NOLINT(misc-include-cleaner)
};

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

// NOLINTNEXTLINE(clang-analyzer-optin.performance.Padding): one per worker; grouped by use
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
        , refs_(static_cast<usize>(r.pool_small) + r.pool_large, 0)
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
        for (usize k = 0; k < gro_batch; ++k) {
            msghdr& h = gro_msg_.at(k).msg_hdr;
            h.msg_name = &rx_addr_.at(k);
            h.msg_iov = gro_iov_.at(k).data();
            h.msg_iovlen = gro_iov_.at(k).size();
            gro_iov_.at(k).at(0).iov_len = rx_room;
            gro_iov_.at(k).at(1).iov_len = gro_room - rx_room;
        }
        for (usize i = 0; i < tx_msg_.size(); ++i) {
            msghdr& h = tx_msg_.at(i).msg_hdr;
            h.msg_namelen = sizeof(sockaddr_in6);
            h.msg_iov = &tx_iov_.at(i);
            h.msg_iovlen = 1;
        }
        for (usize i = 0; i < split_msg_.size(); ++i) {
            msghdr& h = split_msg_.at(i).msg_hdr;
            h.msg_namelen = sizeof(sockaddr_in6);
            h.msg_iov = &split_iov_.at(i);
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
            // Feature 5 §4: announce the sleep, then look for jobs helpers
            // finished; a helper that finishes later sees the flag and rings.
            rxp_.sleeping.store(true, std::memory_order_seq_cst);
            auto const n = epoll_.wait(ev, busy() ? 0 : wait_timeout_ms());
            rxp_.sleeping.store(false, std::memory_order_relaxed);
            take_token();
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
                tun_in = tun_in || (tag == tag_tun && !tun_lost_);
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
                rx_peer_ = no_peer;
                in_peer_ = no_peer;
                if (udp_out) {
                    flush_sends();
                }
                serve(udp_in && !udp_paused_, tun_in && !tun_paused_ && tx_n_ == 0);
                retire_rx();
                flush_tun();
                end_tx_drain();
                flush_sends();
                if (bell) {
                    (void)slot_.doorbell.drain();
                    retry_staged();
                    end_tx_drain();
                    flush_sends();
                }
                stole_ = offload_ && steal_burst();
                if (std::exchange(take_back_, false)) {
                    take_back_all();
                }
                note_load();
                hold_for_open_jobs();
            }
            update_interest();
            slot_.heartbeat.beats.add();
        }
        stop_rx();
    }

private:
    WorkerCounters& counters() noexcept { return slot_.counters; }

    // Work to do without waiting. 0064: own jobs with nobody pulling run before sleeping.
    [[nodiscard]] bool busy() noexcept
    {
        if (stole_ || rxp_.table.any_retirable() || txp_.table.any_retirable()) {
            return true;
        }
        if (own_waiting() && rt_.pulling.load(std::memory_order_seq_cst) == 0) {
            take_back_ = true;
            return true;
        }
        return false;
    }

    // 0064: a waker counted this worker as pulling.
    void take_token() noexcept
    {
        if (rxp_.pull_token.load(std::memory_order_relaxed) &&
            rxp_.pull_token.exchange(false, std::memory_order_acquire) &&
            std::exchange(pulling_, true)) {
            rt_.pulling.fetch_sub(1, std::memory_order_seq_cst); // counted twice
        }
    }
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
                budget -= std::min(got, budget);
            }
            if (tun && budget > 0) {
                // With offloads one read can carry up to 64 segments; they
                // count against the budget, which may run out mid-read.
                usize const got = vnet_ ? serve_tun_vnet(std::min(budget, slice), tun)
                                        : serve_tun(std::min(budget, slice), tun);
                budget -= std::min(got, budget);
            }
        }
    }

    // --- receive (§6 UDP) -----------------------------------------------

    usize serve_udp(usize want, bool& more) noexcept
    {
        if (gro_) {
            return serve_udp_gro(want, more);
        }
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
        end_drain();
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
        on_buffer(b, std::span<u8>(static_cast<u8*>(rx_iov_.at(i).iov_base), m.msg_len), m.msg_len,
                  rx_addr_.at(i));
    }

    // Feature 4 §4.1: up to R receives, each maybe a GRO batch. Returns the
    // datagrams taken, which may exceed `want`.
    usize serve_udp_gro(usize want, bool& more) noexcept
    {
        if (pool_.available(SizeClass::large) < gro_batch) {
            pause_udp(true); // §8.4: R Large buffers or none
            more = false;
            return 0;
        }
        usize k = 0;
        usize const r = std::min(want, gro_batch);
        for (; k < r; ++k) {
            auto const s = pool_.alloc_bytes(SizeClass::small);
            if (!s) {
                break;
            }
            auto const l = pool_.alloc_bytes(SizeClass::large);
            if (!l) {
                pool_.free(s->id);
                break;
            }
            rx_buf_.at(k) = s->id;
            gro_large_.at(k) = l->id;
            auto& iov = gro_iov_.at(k);
            iov.at(0).iov_base = s->bytes.subspan(rt::headroom, rx_room).data();
            iov.at(1).iov_base =
                l->bytes.subspan(rt::headroom + rx_room, gro_room - rx_room).data();
            msghdr& h = gro_msg_.at(k).msg_hdr;
            h.msg_namelen = sizeof(sockaddr_in6);
            h.msg_control = gro_ctl_.at(k).data();
            h.msg_controllen = os::gro_cmsg_space;
        }
        if (k == 0) {
            pause_udp();
            more = false;
            return 0;
        }
        auto const n = os::recv_batch(slot_.udp.get(), std::span(gro_msg_).first(k));
        usize const got = n.value_or(0);
        usize taken = 0;
        for (usize i = 0; i < got; ++i) {
            taken += on_gro_message(i);
        }
        end_drain();
        for (usize i = got; i < k; ++i) {
            pool_.free(rx_buf_.at(i));
            pool_.free(gro_large_.at(i));
        }
        if (got < k) {
            more = false;
        }
        return taken;
    }

    // One receive: a datagram or a GRO batch of `g`-byte datagrams. A long
    // one is made contiguous in the Large buffer.
    usize on_gro_message(usize i) noexcept
    {
        mmsghdr const& m = gro_msg_.at(i);
        BufId const small = rx_buf_.at(i);
        BufId const large = gro_large_.at(i);
        if ((m.msg_hdr.msg_flags & MSG_TRUNC) != 0 || m.msg_len == 0) {
            counters().malformed.add();
            pool_.free(small);
            pool_.free(large);
            return 1;
        }
        usize const len = m.msg_len;
        usize g = os::gro_segment_size(m.msg_hdr);
        if (g == 0 || g >= len) {
            g = len;
        }
        auto* at = static_cast<u8*>(gro_iov_.at(i).at(0).iov_base);
        if (len <= rx_room) {
            pool_.free(large);
            if (g == len) {
                // The common case without GRO merging: as before.
                on_buffer(small, std::span<u8>(at, len), len, rx_addr_.at(i));
                return 1;
            }
        }
        usize const segs = (len + g - 1) / g;
        if (segs > 1) {
            counters().rx_gro_messages.add();
            counters().rx_gro_segments.add(segs);
        }
        if (len <= rx_room) {
            on_buffer(small, std::span<u8>(at, len), g, rx_addr_.at(i));
            return segs;
        }
        // Datagrams wholly in the Small part are served there; only the one that
        // straddles into the Large part is made contiguous (0054, 0057).
        u8* const whole = pool_.bytes(large).subspan(rt::headroom, gro_room).data();
        usize const in_small = rx_room / g * g;
        std::ranges::copy(std::span<u8 const>(at, rx_room).subspan(in_small),
                          std::span<u8>(whole, rx_room).subspan(in_small).begin());
        if (in_small != 0) {
            on_buffer(small, std::span<u8>(at, in_small), g, rx_addr_.at(i));
        } else {
            pool_.free(small);
        }
        on_buffer(large, std::span<u8>(whole, len).subspan(in_small), g, rx_addr_.at(i));
        return segs;
    }

    // The `g`-byte datagrams of `all`, in buffer `b`. Jobs and the TUN flush
    // take references to `b`; it is freed when the last one goes.
    void on_buffer(BufId b, std::span<u8> all, usize g, sockaddr_in6 const& from) noexcept
    {
        ref(b) = 1;
        if (all.empty()) {
            counters().malformed.add();
        }
        for (usize off = 0; off < all.size(); off += g) {
            std::span<u8> const d = all.subspan(off, std::min(g, all.size() - off));
            auto const type = proto::classify(d);
            if (!type) {
                counters().malformed.add();
            } else if (*type != proto::MessageType::data) {
                to_handshake(d, from);
            } else {
                on_data(b, d, from);
            }
        }
        release(b);
    }

    [[nodiscard]] u16& ref(BufId b) noexcept
    {
        usize const i = b.size_class() == SizeClass::small ? b.slot() : rt_.pool_small + b.slot();
        STYX_ASSERT(i < refs_.size());
        return refs_[i]; // NOLINT(cppcoreguidelines-pro-bounds-constant-array-index): checked
    }

    void release(BufId b) noexcept
    {
        u16& r = ref(b);
        STYX_ASSERT(r > 0);
        if (--r == 0) {
            pool_.free(b);
        }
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

    // --- the receive pipeline (Feature 5 §2 to §5) -------------------------

    // Stage 1 for one data message in buffer `b`: steps 2 to 5, then into its
    // peer's open job. A known replay or a forged index costs no AEAD.
    void on_data(BufId b, std::span<u8> d, sockaddr_in6 const& from) noexcept
    {
        auto const rx = sessions().prepare(d, now_);
        if (!rx) {
            counters().rx_drop.at(static_cast<usize>(rx.error())).add();
            return;
        }
        auto const peer = static_cast<u32>(rx->keypair->peer);
        if (in_peer_ != peer) {
            in_peer_ = peer;
            in_owned_ = peers().immutable(rx->keypair->peer).owner == slot_.id;
        }
        // §3: commit() runs only on the peer's owner. Steering makes this
        // hold; a packet that arrives elsewhere is dropped, never committed.
        if (!in_owned_) {
            counters().misrouted.add();
            return;
        }
        // No helper to hand work to: open and commit now, as Feature 4 did (§1 rule 3).
        if (!offload_) {
            if (!session::SessionTable::open(*rx)) {
                counters().rx_drop.at(static_cast<usize>(session::RxDrop::auth_failed)).add();
            } else if (commit_one(b, *rx, from)) {
                ++ref(b);
            }
            return;
        }
        if (rx_open_ != no_slot && rx_open_peer_ != peer) {
            close_job();
        }
        if (rx_open_ == no_slot && !open_job(peer)) {
            return;
        }
        RxJob& j = rxp_.table.job(rx_open_);
        u32 const i = j.count++;
        rxp_.items.at(rx_open_).at(i) = RxItem{.rx = *rx};
        item_buf_.at(rx_open_).at(i) = b;
        // A GRO batch's datagrams share one source: store it once per job.
        if (&from != last_from_) {
            last_from_ = &from;
            slot_src_.at(rx_open_).at(src_n_++) = from;
        }
        item_src_.at(rx_open_).at(i) = static_cast<u8>(src_n_ - 1);
        ++ref(b);
        if (j.count == job_min()) {
            close_job();
        }
    }

    // §5.1, either direction: room in `table` for `peer`'s next job; when
    // all slots are busy, stage 1 waits. A peer at its share waits briefly for
    // its helpers, then loses the packets, so a stalled helper delays only its
    // own peer (0058). drain(take): run own queued jobs if `take`, then retire.
    template <typename Table, typename Drain>
    [[nodiscard]] bool make_room(Table const& table, u32 peer, u32& stalled, usize packets,
                                 Counter& dropped, Drain const& drain) noexcept
    {
        // 0060: a share in packets, and at most 3/4 of the slots, so others keep some.
        auto const at_share = [&] {
            return table.open_packets_for(peer) >= packets || table.open_for(peer) >= peer_slots_;
        };
        if (at_share()) {
            drain(true);
            // Waited once already: drop until its helper catches up.
            i64 const until = peer == stalled ? 0 : rt::clock_now().ns + peer_wait_ns;
            while (at_share()) {
                if (rt::clock_now().ns > until) {
                    stalled = peer;
                    dropped.add();
                    return false;
                }
                drain(false);
            }
        }
        if (peer == stalled) {
            stalled = no_peer;
        }
        if (table.full()) {
            counters().inflight_full.add();
            drain(true);
            while (table.full()) {
                drain(false); // a helper holds the rest; it never blocks (§4)
            }
        }
        return true;
    }

    // §5.1: a slot for `peer`'s next receive job.
    [[nodiscard]] bool open_job(u32 peer) noexcept
    {
        auto const drain = [this](bool take) noexcept {
            if (take) {
                take_own();
            }
            retire_rx();
        };
        if (!make_room(rxp_.table, peer, stalled_peer_, rx_peer_packets_,
                       counters().inflight_peer_full, drain)) {
            return false;
        }
        auto const s = rxp_.table.open(peer, RxJob{});
        STYX_ASSERT(s.has_value());
        rx_open_ = *s;
        rx_open_peer_ = peer;
        prefetch_items(rxp_.items.at(*s), true);
        last_from_ = nullptr;
        src_n_ = 0;
        return true;
    }

    // §3: small jobs, and every job when no helper exists, run inline now;
    // others wait on this worker's deque, and a backlog rings one helper.
    void close_job() noexcept
    {
        u32 const s = std::exchange(rx_open_, no_slot);
        if (!offload_ || rxp_.table.job(s).count < job_min() || !rxp_.jobs().push(s)) {
            run_rx_job(rxp_, s, false);
            retire_rx();
            return;
        }
        ++rx_queued_;
        pass_queued_ += rxp_.table.job(s).count >= rx_job_min ? 1 : 0; // full jobs mean load
        maybe_wake(rxp_.jobs().approx_size());
    }

    // The drain ended: close the open job, then run what no helper took.
    void end_drain() noexcept
    {
        if (rx_open_ != no_slot) {
            close_job();
        }
        if (!push_mode_) {
            take_own();
        } else {
            trim_own(rxp_, rx_top_); // 0064: keep the owner's share of the work bounded
        }
        retire_rx();
    }

    void take_own() noexcept
    {
        if (rx_queued_ == 0) {
            return; // only this worker pushes: nothing since the last take
        }
        while (auto const s = rxp_.jobs().take()) {
            run_rx_job(rxp_, *s, false);
        }
        rx_queued_ = 0;
    }

    // 0064: under load, a helper per two waiting jobs; else one past T, as
    // before. The token counts the woken one as pulling (tests/genmc/push_wake.c).
    void maybe_wake(usize depth) noexcept
    {
        // An RMW, not a fence (GCC's TSan has none): it orders the push before the read.
        u32 p = rt_.pulling.fetch_add(0, std::memory_order_seq_cst);
        if (push_mode_ ? depth <= 2 * usize{p} : (p != 0 || depth <= waiting_max())) {
            return;
        }
        u32 const n = rt_.workers;
        for (u32 k = 1; k < n; ++k) {
            WorkerSlot& w = rt_.worker((slot_.id + k) % n);
            if (!w.rx.sleeping.load(std::memory_order_seq_cst)) {
                continue;
            }
            if (rt_.pulling.compare_exchange_strong(p, p + 1, std::memory_order_seq_cst,
                                                    std::memory_order_relaxed)) {
                if (w.rx.pull_token.exchange(true, std::memory_order_acq_rel)) {
                    rt_.pulling.fetch_sub(1, std::memory_order_seq_cst); // rung, not yet awake
                    return;
                }
                w.doorbell.ring();
                counters().doorbells_rung.add();
            }
            return;
        }
    }

    // Under load, leave two jobs per pulling helper; run the newest of the rest.
    // No steal since the last pass (helpers stalled or busy): run them all.
    template <typename Pipe>
    void trim_own(Pipe& pipe, i64& last_top) noexcept
    {
        i64 const top = pipe.jobs().top_snapshot();
        bool const stuck = top == last_top;
        last_top = top;
        usize const cap =
            stuck ? 0 : 2 * usize{std::max(rt_.pulling.load(std::memory_order_relaxed), 1U)};
        while (pipe.jobs().approx_size() > cap) {
            auto const s = pipe.jobs().take();
            if (!s) {
                return;
            }
            if (stuck) {
                counters().stuck_takebacks.add();
            }
            if constexpr (std::is_same_v<Pipe, RxPipe>) {
                run_rx_job(pipe, *s, false);
            } else {
                run_tx_job(pipe, *s, false);
            }
        }
    }

    [[nodiscard]] bool own_waiting() noexcept
    {
        return !rxp_.jobs().looks_empty() || !txp_.jobs().looks_empty();
    }

    // Before sleeping with nobody pulling: run what is left, then retire.
    void take_back_all() noexcept
    {
        take_own();
        retire_rx();
        flush_tun();
        take_own_tx();
        retire_tx();
        flush_sends();
    }

    // 0064: load means jobs queued in two passes running; a pass without ends it.
    void note_load() noexcept
    {
        load_passes_ = pass_queued_ != 0 ? load_passes_ + 1 : 0;
        pass_queued_ = 0;
        push_mode_ = load_passes_ >= 2;
        if (push_mode_) {
            counters().push_passes.add();
        }
    }

    // A job in any other worker's deque.
    [[nodiscard]] bool others_waiting() noexcept
    {
        for (u32 v = 0; v < rt_.workers; ++v) {
            WorkerSlot& w = rt_.worker(v);
            if (v != slot_.id && (!w.rx.jobs().empty_seq_cst() || !w.tx.jobs().empty_seq_cst())) {
                return true;
            }
        }
        return false;
    }

    // §4: one job from another worker's deque, starting at a rotating victim.
    [[nodiscard]] bool steal_one() noexcept
    {
        u32 const n = rt_.workers;
        for (u32 k = 0; k < n; ++k) {
            u32 const v = (victim_ + k) % n;
            if (v == slot_.id) {
                continue;
            }
            WorkerSlot& w = rt_.worker(v);
            u32 s = 0;
            if (w.rx.jobs().steal(s) == WsDeque<u32>::Steal::taken) {
#if STYX_FAULT_POINTS
                steal_fault_point(v, static_cast<u32>(w.rx.items.at(s).at(0).rx.keypair->peer));
#endif
                run_rx_job(w.rx, s, true);
            } else if (w.tx.jobs().steal(s) == WsDeque<u32>::Steal::taken) {
#if STYX_FAULT_POINTS
                steal_fault_point(v, w.tx.table.job(s).peer);
#endif
                run_tx_job(w.tx, s, true);
            } else {
                continue;
            }
            // One ring per backlog, not per job: the last job taken wakes the owner (0058).
            if (w.rx.jobs().empty_seq_cst() && w.tx.jobs().empty_seq_cst() &&
                w.rx.sleeping.load(std::memory_order_seq_cst)) {
                w.doorbell.ring();
            }
            counters().jobs_stolen.add();
            slot_.heartbeat.beats.add();
            victim_ = v;
            return true;
        }
        victim_ = (victim_ + 1) % n;
        counters().steal_attempts_empty.add();
        return false;
    }

    // Several jobs per wakeup when a backlog waits (0059). The cap bounds
    // the wait of this worker's own sources.
    [[nodiscard]] bool steal_burst() noexcept
    {
        usize k = 0;
        while (k < steal_burst_max && steal_one()) {
            ++k;
        }
        if (k > 0 && !pulling_) {
            rt_.pulling.fetch_add(1, std::memory_order_seq_cst);
            pulling_ = true;
        } else if (k == 0 && pulling_) {
            // Park as the model does: announce, stop pulling, look once more.
            rxp_.sleeping.store(true, std::memory_order_seq_cst);
            rt_.pulling.fetch_sub(1, std::memory_order_seq_cst);
            pulling_ = false;
            return others_waiting();
        }
        return k > 0;
    }

    // --- the send pipeline (Feature 5 §2, §5.2) ----------------------------

    // §5.2: a counter block for `count` packets, or none (no keypair, or the limit).
    [[nodiscard]] session::TxBlock reserve(PeerId peer, usize count) noexcept
    {
        auto const b = sessions().reserve(peer, count, now_);
        if (b.at_limit) {
            counters().nonce_block_limit_stage.add();
        }
        if (b.rekey_wanted) {
            want_handshake(peer, WantReason::rekey_on_send);
        }
        return b;
    }

    // Stage 1 done for tx_pkt_[0, count) under `b`: the job takes a slot in
    // its peer's order. Small jobs run inline; others wait on the deque.
    template <typename BufOf>
    void submit_tx(PeerId peer, session::TxBlock const& b, sockaddr_in6 const& to, usize count,
                   bool gso, u32 cap, BufOf buf_of) noexcept
    {
        auto const p = static_cast<u32>(peer);
        usize const bufs = gso ? 1 : count;
        auto const drain = [this](bool take) noexcept {
            if (take) {
                take_own_tx();
            }
            retire_tx();
        };
        if (!make_room(txp_.table, p, tx_stalled_peer_, tx_peer_packets_,
                       counters().tx_inflight_peer_full, drain)) {
            for (usize k = 0; k < bufs; ++k) {
                pool_.free(buf_of(k));
            }
            return;
        }
        auto const s = txp_.table.open(
            p,
            TxJob{.block = b, .peer = p, .count = static_cast<u32>(count), .mtu = cap, .gso = gso});
        STYX_ASSERT(s.has_value());
        std::copy_n(tx_pkt_.begin(), count, txp_.packets.at(*s).begin());
        for (usize k = 0; k < bufs; ++k) {
            tx_slot_buf_.at(*s).at(k) = buf_of(k);
        }
        tx_slot_to_.at(*s) = to;
        if (count < job_min() || !txp_.jobs().push(*s)) {
            run_tx_job(txp_, *s, false);
            retire_tx();
            return;
        }
        ++tx_queued_;
        pass_queued_ += count >= rx_job_min ? 1 : 0;
        maybe_wake(txp_.jobs().approx_size());
    }

    void take_own_tx() noexcept
    {
        if (tx_queued_ == 0) {
            return; // only this worker pushes: nothing since the last take
        }
        while (auto const s = txp_.jobs().take()) {
            run_tx_job(txp_, *s, false);
        }
        tx_queued_ = 0;
    }

    // Input read: run the send jobs no helper took, then retire.
    void end_tx_drain() noexcept
    {
        if (!push_mode_) {
            take_own_tx();
        } else {
            trim_own(txp_, tx_top_);
        }
        retire_tx();
    }

    // Stage 3 on send: done slots in per-peer order. Their datagrams join the
    // send batch, which one sendmmsg flushes across jobs (§2).
    void retire_tx() noexcept
    {
        txp_.table.retire([this](u32 s, TxJob const& j) { retire_tx_job(s, j); });
    }

    void retire_tx_job(u32 s, TxJob const& j) noexcept
    {
        (j.stolen ? counters().tx_jobs_offloaded : counters().tx_jobs_inline).add();
        auto const pkts = std::span<TxPacket const>(txp_.packets.at(s)).first(j.count);
        if (j.gso) {
            u32 total = 0;
            for (TxPacket const& t : pkts) {
                total += t.wire_len;
            }
            queue_message(tx_slot_to_.at(s),
                          TxEntry{.buf = tx_slot_buf_.at(s).at(0),
                                  .length = total,
                                  .dest = 0,
                                  .offset = tx_offset,
                                  .gso = static_cast<u16>(j.count > 1 ? pkts[0].wire_len : 0)});
        } else {
            queue_singles(tx_slot_to_.at(s), pkts,
                          [&](usize k) { return tx_slot_buf_.at(s).at(k); });
        }
        note_sent(PeerId{j.peer}, j.count); // §7: stage 3, once per job
    }

    // Stage 3: done slots in per-peer order, each packet committed in order.
    void retire_rx() noexcept
    {
        rxp_.table.retire([this](u32 s, RxJob const& j) { retire_job(s, j); });
    }

    void retire_job(u32 s, RxJob const& j) noexcept
    {
        (j.stolen ? counters().jobs_offloaded : counters().jobs_inline).add();
        for (u32 i = 0; i < j.count; ++i) {
            RxItem const& it = rxp_.items.at(s).at(i);
            BufId const b = item_buf_.at(s).at(i);
            if ((j.failed >> i & 1U) != 0) {
                counters().rx_drop.at(static_cast<usize>(session::RxDrop::auth_failed)).add();
                release(b);
            } else if (!commit_one(b, it.rx, slot_src_.at(s).at(item_src_.at(s).at(i)))) {
                release(b);
            }
        }
    }

    // §7 (orderly stop): no more input or stealing; finish this worker's jobs.
    void stop_rx() noexcept
    {
        {
            session::RcuReadLock const lock;
            end_drain();
            while (rxp_.table.open_count() > 0) {
                retire_rx();
            }
            write_tun();
            take_own_tx();
            while (txp_.table.open_count() > 0) {
                retire_tx();
            }
            flush_sends();
        }
        rx_hold_.reset();
    }

    // Open slots' keypairs must outlive this wakeup's read section (invariant 6).
    void hold_for_open_jobs() noexcept
    {
        if (rxp_.table.open_count() + txp_.table.open_count() == 0) {
            rx_hold_.reset();
        } else if (!rx_hold_) {
            rx_hold_.emplace();
        }
    }

    // §6.1 steps 7 to 13 for one opened packet. True if it waits for the TUN
    // flush, holding its reference to `b`.
    [[nodiscard]] bool commit_one(BufId b, session::RxPacket const& rx,
                                  sockaddr_in6 const& from) noexcept
    {
        PeerId const peer = rx.keypair->peer;
        // A GRO batch is nearly always one peer: look it up once (0046).
        if (rx_peer_ != static_cast<u32>(peer)) {
            rx_peer_ = static_cast<u32>(peer);
            rx_act_ = &peers().activity(peer);
        }
        auto const c = sessions().commit(rx, now_);
        PeerActivity& act = *rx_act_;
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
            if (release_n_ == release_.size() || deliver_n_ == deliver_.size()) {
                write_tun();
            }
            if (vnet_) {
                // Feature 4 §4.2 and §6: to the coalescer, which writes it
                // merged or alone, in order within its flow.
                auto const at = static_cast<usize>(c.packet.data() - rx.plaintext.data());
                std::span<u8> const p = rx.plaintext.subspan(at, c.packet.size());
                // One full parse per run of same-shaped packets (decision 0057).
                auto h = io::parse_in_run(p, rx_run_);
                if (!h) {
                    h = io::parse_inner(p);
                    if (h && h->total_len == p.size()) {
                        rx_run_ = io::run_of(p, *h);
                    }
                }
                if (h && h->total_len == p.size()) {
                    coalescer_.offer(p, *h, tun_sink_);
                } else {
                    tun_sink_.write(io::VnetHdr{}, std::array{std::span<u8 const>(p)});
                }
                release_.at(release_n_++) = b;
                return true;
            }
            deliver_.at(deliver_n_++) = Delivery{.buf = b, .packet = c.packet};
            return true;
        }
        case CommitKind::keepalive:
            counters().rx_keepalive.add();
            break;
        case CommitKind::control:
            on_ctl(peer, c.packet);
            break;
        case CommitKind::drop:
            counters().rx_drop.at(static_cast<usize>(c.reason)).add();
            break;
        }
        return false;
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

    // Feature 6 §5: to control, which acks requests and drives probing.
    void on_ctl(PeerId peer, std::span<u8 const> plaintext) noexcept
    {
        auto const m = proto::parse_ctl(plaintext);
        if (!m) {
            counters().ctl_rx_bad.add();
            return;
        }
        auto const r = slot_.events.try_push_notify(WorkerEvent{.kind = WorkerEventKind::ctl,
                                                                .detail = static_cast<u8>(m->kind),
                                                                .size = m->size,
                                                                .peer = static_cast<u32>(peer),
                                                                .token = m->token});
        if (r == rt::PushResult::full) {
            counters().events_dropped.add();
        } else if (r == rt::PushResult::pushed_wake) {
            rt_.control_bell->ring();
        }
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
        write_tun();
        if (promoted_pending_) {
            promoted_pending_ = false;
            retry_staged();
        }
    }

    // The packets committed so far, to the TUN; then their buffers' references go.
    void write_tun() noexcept
    {
        if (vnet_) {
            coalescer_.flush(tun_sink_);
            for (usize i = 0; i < release_n_; ++i) {
                release(release_.at(i));
            }
            release_n_ = 0;
        }
        for (usize i = 0; i < deliver_n_; ++i) {
            Delivery const& d = deliver_.at(i);
            auto const w = os::write_packet(slot_.tun.get(), d.packet);
            if (!w || !*w) {
                counters().tun_write_drop.add();
#if STYX_FAULT_POINTS
            } else {
                tun_fault_point(std::array{std::span<u8 const>(d.packet)});
#endif
            }
            release(d.buf);
        }
        deliver_n_ = 0;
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
                if (!len) {
                    lose_tun(len.error());
                }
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
            auto const peer = rt_.sessions->route(view->family(), view->destination());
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
        u32 const path = cached_path(peer);
        u32 const e = path_e(path, rt_.mtu);
        if (e < rt_.mtu) {
            count = fit_path(count, e, (path & path_probing) != 0);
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
        if (!encrypt_and_queue(peer, *to, count, e,
                               [&](usize k) { return tun_buf_.at(group_.at(k)); })) {
            stage_group(peer, count);
        }
    }

    // Feature 6 §4: group_[0, count) without the packets over E that must be
    // dropped (each answered with a PTB); returns how many are left.
    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters): named at its one call
    usize fit_path(usize count, u32 e, bool probing) noexcept
    {
        usize kept = 0;
        for (usize k = 0; k < count; ++k) {
            usize const i = group_.at(k);
            std::span<u8 const> const pkt(tun_data_.at(i) + rt::headroom, tun_len_.at(i));
            if (pkt.size() > e) {
                if (over_mtu_drop(pkt, probing)) {
                    counters().tx_over_mtu_dropped.add();
                    send_ptb(pkt, e);
                    pool_.free(tun_buf_.at(i));
                    continue;
                }
                counters().tx_over_mtu_fragmented.add();
            }
            group_.at(kept++) = i;
        }
        return kept;
    }

    // §4's table for one inner packet over E: IPv4 with DF set, or IPv6 over
    // 1280, is dropped once the path is settled; anything else goes whole.
    [[nodiscard]] static bool over_mtu_drop(std::span<u8 const> pkt, bool probing) noexcept
    {
        if (probing) {
            return false;
        }
        if (static_cast<proto::IpFamily>(pkt[0] >> 4U) == proto::IpFamily::v4) {
            return (pkt[io::off::ipv4_flags_fragment] & ipv4_df_byte) != 0;
        }
        return pkt.size() > ipv6_min_mtu;
    }

    // §4.1: a PTB for `pkt` to this worker's TUN queue, at most 100 a second
    // with a burst of 20.
    void send_ptb(std::span<u8 const> pkt, u32 e) noexcept
    {
        i64 const elapsed = now_.ns - ptb_refill_ns_;
        if (elapsed >= ptb_interval_ns) {
            auto const add = static_cast<u64>(elapsed / ptb_interval_ns);
            ptb_tokens_ = static_cast<u32>(std::min<u64>(ptb_burst, ptb_tokens_ + add));
            ptb_refill_ns_ = ptb_tokens_ == ptb_burst
                                 ? now_.ns
                                 : ptb_refill_ns_ + (static_cast<i64>(add) * ptb_interval_ns);
        }
        if (ptb_tokens_ == 0) {
            counters().ptb_limited.add();
            return;
        }
        std::array<u8, io::vnet::size + io::ptb_max_v6> buf{}; // a zero vnet header: no GSO
        usize const head = vnet_ ? io::vnet::size : 0;
        usize const n = io::build_ptb(pkt, static_cast<u16>(e), std::span(buf).subspan(head));
        if (n == 0) {
            return;
        }
        --ptb_tokens_;
        auto const w = os::write_packet(slot_.tun.get(), std::span(buf).first(head + n));
        if (w && *w) {
            counters().ptb_sent.add();
        } else {
            counters().tun_write_drop.add();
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
    bool encrypt_and_queue(PeerId peer, sockaddr_in6 const& to, usize count, u32 cap,
                           BufOf buf_of) noexcept
    {
        auto const b = reserve(peer, count);
        if (b.keypair == nullptr) {
            return false;
        }
        if (offload_) {
            submit_tx(peer, b, to, count, false, cap, buf_of);
            return true;
        }
        seal_block(b, std::span(tx_pkt_).first(count), cap);
        note_sent(peer, count);
        queue_singles(to, std::span<TxPacket const>(tx_pkt_).first(count), buf_of);
        return true;
    }

    // Sealed single datagrams into the send batch, with one destination.
    template <typename BufOf>
    void queue_singles(sockaddr_in6 const& to, std::span<TxPacket const> pkts,
                       BufOf buf_of) noexcept
    {
        u32 dest = no_dest; // added with the first packet that fits
        for (usize k = 0; k < pkts.size(); ++k) {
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
            tx_.at(tx_n_++) = TxEntry{.buf = buf_of(k),
                                      .length = pkts[k].wire_len,
                                      .dest = dest,
                                      .offset = tx_offset,
                                      .gso = 0};
        }
    }

    // After encrypting `count` packets for `peer`: activity ticks and the
    // counter, once per batch (Feature 3 §3.2).
    void note_sent(PeerId peer, usize count) noexcept
    {
        PeerActivity& act = peers().activity(peer);
        u32 const tick = tick_of(now_);
        store_tick(act.last_tx, tick);
        if (act.last_data_tx.load(std::memory_order_relaxed) != tick) {
            // Feature 3 §3.2: the first data sent since the last receive.
            // Stored before tx_data, which publishes it (seq_cst in touch).
            if (restarts_tx_first(act.tx_first_since_rx.load(std::memory_order_relaxed),
                                  act.last_rx.load(std::memory_order_relaxed), tick)) {
                act.tx_first_since_rx.store(tick, std::memory_order_relaxed);
            }
            touch(act, act.last_data_tx, tick, peer, lifecycle::wake_tx);
        }
        counters().tx_data.add(count);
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
    // wakeup (§7.1), shared by sending and the roaming check. Its Feature 6
    // path word comes with it (path_cache_).
    [[nodiscard]] sockaddr_in6 const& cached_endpoint(PeerId peer) noexcept
    {
        if (endpoint_cache_peer_ != static_cast<u32>(peer)) {
            endpoint_cache_ = peers().endpoint(peer).load();
            path_cache_ = peers().control(peer).path.load(std::memory_order_relaxed);
            endpoint_cache_peer_ = static_cast<u32>(peer);
        }
        return endpoint_cache_;
    }

    [[nodiscard]] u32 cached_path(PeerId peer) noexcept
    {
        (void)cached_endpoint(peer);
        return path_cache_;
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
                bool const removed =
                    peers().control(peer).removed.load(std::memory_order_relaxed) != 0;
                while (!staging_.empty(p)) {
                    (removed ? counters().staged_dropped_removed : counters().staged_dropped).add();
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
            u32 const cap = path_e(cached_path(peer), rt_.mtu);
            if (!encrypt_and_queue(peer, *to, count, cap,
                                   [&](usize k) { return staged_buf_.at(k); })) {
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
                msghdr& h = tx_msg_.at(i).msg_hdr;
                tx_iov_.at(i).iov_base = pool_.bytes(e.buf).data() + e.offset;
                tx_iov_.at(i).iov_len = e.length;
                h.msg_name = &tx_dest_.at(e.dest);
                if (e.gso != 0) {
                    os::set_udp_segment(h, tx_ctl_.at(i), e.gso);
                } else if (h.msg_control != nullptr) {
                    os::clear_control(h);
                }
            }
            auto const sent = os::send_batch(slot_.udp.get(), std::span(tx_msg_).first(tx_n_));
            usize done = 0;
            if (!sent && tx_.at(0).gso != 0 && sent.error().code == EMSGSIZE) {
                // Segments over the path MTU (0048): singles, which the kernel fragments.
                counters().tx_gso_mtu_splits.add();
                send_split(tx_.at(0));
                done = 1;
            } else if (!sent && tx_.at(0).gso != 0 &&
                       (sent.error().code == EIO || sent.error().code == EINVAL)) {
                // Feature 4 §2.2: UDP_SEGMENT refused. GSO off for good; resend as singles.
                gso_ = false;
                counters().tx_gso_fallbacks.add();
                send_split(tx_.at(0));
                done = 1;
            } else if (!sent) {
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

    // Feature 4 §2.2 fallback: one GSO message sent as single datagrams.
    void send_split(TxEntry const& e) noexcept
    {
        u8* const base = pool_.bytes(e.buf).data() + e.offset;
        usize const segs = (e.length + e.gso - 1) / e.gso;
        STYX_ASSERT(segs <= split_msg_.size());
        for (usize k = 0; k < segs; ++k) {
            usize const at = k * e.gso;
            split_iov_.at(k).iov_base = base + at; // NOLINT(*-pointer-arithmetic): within e.length
            split_iov_.at(k).iov_len = std::min<usize>(e.gso, e.length - at);
            split_msg_.at(k).msg_hdr.msg_name = &tx_dest_.at(e.dest);
        }
        usize done = 0;
        while (done < segs) {
            auto const n =
                os::send_batch(slot_.udp.get(), std::span(split_msg_).subspan(done, segs - done));
            if (!n || *n == 0) {
                counters().udp_send_error.add(segs - done);
                break;
            }
            done += *n;
        }
    }

    // --- send with the virtio-net header (Feature 4 §3) -------------------

    // Reads up to `want` segments from the TUN queue: singles are batched as
    // before, super-packets segmented and sent as UDP_SEGMENT messages.
    usize serve_tun_vnet(usize want, bool& more) noexcept
    {
        usize taken = 0;
        tun_n_ = 0;
        // One Large buffer per wakeup takes whatever does not fit a Small
        // one; it is free again after each super-packet is segmented.
        auto const in = pool_.alloc_bytes(SizeClass::large);
        if (!in) {
            pause_tun(true);
            more = false;
            return 0;
        }
        while (taken < want) {
            // §8.4: a Small buffer for the read and a Large one for a
            // super-packet's output.
            if (pool_.available(SizeClass::large) < 1 || pool_.available(SizeClass::small) < 1) {
                pause_tun(pool_.available(SizeClass::large) < 1);
                more = false;
                break;
            }
            if (tun_n_ == batch) {
                route_and_send(tun_n_);
                tun_n_ = 0;
            }
            // Scatter: a single packet lands in place in the Small buffer; a
            // super-packet continues into the Large one.
            auto const b = pool_.alloc_bytes(SizeClass::small);
            STYX_ASSERT(b.has_value());
            std::span<u8> const small = b->bytes.subspan(vnet_read_at);
            std::span<u8> const big =
                in->bytes.subspan(vnet_read_at, io::vnet::size + max_superpacket);
            std::array<iovec, 2> iov{{
                {.iov_base = small.data(), .iov_len = small.size()},
                {.iov_base = big.subspan(small.size()).data(),
                 .iov_len = big.size() - small.size()},
            }};
            auto const len = os::read_packetv(slot_.tun.get(), iov);
            if (!len || *len == 0) {
                if (!len) {
                    lose_tun(len.error());
                }
                pool_.free(b->id);
                more = false;
                break;
            }
            if (*len <= small.size() && on_tun_small(b->id, small.first(*len))) {
                ++taken;
                continue;
            }
            // A super-packet (or a GSO read that fit): make it contiguous.
            std::ranges::copy(small.first(std::min(*len, small.size())), big.begin());
            pool_.free(b->id);
            taken += on_tun_read(big.first(*len));
        }
        route_and_send(tun_n_);
        tun_n_ = 0;
        pool_.free(in->id);
        return taken;
    }

    // A read that fit a Small buffer: a non-GSO packet joins the batch in
    // place. False for a GSO read (a super-packet).
    bool on_tun_small(BufId b, std::span<u8> read) noexcept
    {
        if (read.size() <= io::vnet::size) {
            counters().vnet_bad.add();
            pool_.free(b);
            return true;
        }
        std::span<u8> const pkt = read.subspan(io::vnet::size);
        auto const vh =
            io::parse_vnet_hdr(std::span<u8 const>(read).first<io::vnet::size>(), pkt.size());
        if (!vh) {
            counters().vnet_bad.add();
            pool_.free(b);
            return true;
        }
        if (vh->gso_type != io::vnet::gso_none) {
            return false;
        }
        if (pkt.size() > rt_.mtu) {
            counters().malformed.add();
            pool_.free(b);
            return true;
        }
        if ((vh->flags & io::vnet::needs_csum) != 0) {
            // The field holds the pseudo-header sum; summing over it
            // finishes the checksum (parse_vnet_hdr bounded both offsets).
            usize const field = usize{vh->csum_start} + vh->csum_offset;
            u16 folded = io::csum_fold(csum_.partial(pkt.subspan(vh->csum_start), 0));
            if (vh->csum_offset == io::vnet::csum_offset_udp && folded == 0) {
                folded = io::udp_csum_zero; // RFC 768: 0 means no checksum
            }
            std::memcpy(pkt.subspan(field, sizeof folded).data(), &folded, sizeof folded);
        }
        tun_buf_.at(tun_n_) = b;
        tun_data_.at(tun_n_) = pool_.bytes(b).data();
        tun_len_.at(tun_n_) = static_cast<u32>(pkt.size());
        ++tun_n_;
        return true;
    }

    // One TUN read: the virtio-net header and the packet after it. Returns
    // the segments it counts for.
    usize on_tun_read(std::span<u8 const> read) noexcept
    {
        if (read.size() <= io::vnet::size) {
            counters().vnet_bad.add();
            return 1;
        }
        std::span<u8 const> const pkt = read.subspan(io::vnet::size);
        auto const vh = io::parse_vnet_hdr(read.first<io::vnet::size>(), pkt.size());
        if (!vh) {
            counters().vnet_bad.add();
            return 1;
        }
        if (vh->gso_type == io::vnet::gso_none) {
            counters().malformed.add(); // over a Small buffer, so over the MTU
            return 1;
        }
        auto const sp = io::plan_segments(*vh, pkt);
        if (!sp) {
            (sp.error() == io::SegmentError::not_segmentable ? counters().inner_bad
                                                             : counters().vnet_bad)
                .add();
            return 1;
        }
        // Packets read before this one go first (one flow stays in order).
        route_and_send(tun_n_);
        tun_n_ = 0;
        send_superpacket(*vh, *sp, pkt);
        return sp->count;
    }

    [[nodiscard]] static io::SegmentLayout layout(u32 cap) noexcept
    {
        return io::SegmentLayout{
            .head_room = proto::data_header_size, .tail_room = crypto::aead_tag_size, .mtu = cap};
    }

    // §3.1 for one super-packet; Feature 6 §4 when its segments exceed E.
    void send_superpacket(io::VnetHdr vh, io::SuperPacket sp, std::span<u8 const> pkt) noexcept
    {
        usize count = sp.count;
        if (sp.inner.payload_offset() + vh.gso_size > rt_.mtu) {
            counters().malformed.add(count); // segments would exceed the tunnel MTU
            return;
        }
        auto const view = proto::InnerPacketView::parse(pkt);
        if (!view) {
            counters().inner_bad.add(count);
            return;
        }
        auto const peer = rt_.sessions->route(view->family(), view->destination());
        if (!peer) {
            counters().no_route.add(count);
            return;
        }
        counters().tx_superpackets.add();
        counters().tx_segments.add(count);
        auto const to = endpoint_of(*peer);
        if (!to) {
            counters().no_endpoint.add(count);
            return;
        }
        u32 const path = cached_path(*peer);
        u32 const e = path_e(path, rt_.mtu);
        auto const fit = fit_superpacket(vh, sp, pkt, path);
        if (!fit) {
            return;
        }
        if (*fit) {
            ptb_for_first(vh, sp, pkt, e); // a re-cut TCP super-packet on a settled path
        }
        count = sp.count;
        if (!staging_.empty(static_cast<u32>(*peer))) {
            send_staged(*peer);
        }
        // No GSO, or packets staged: segments go the single-packet way.
        if (!gso_ || !staging_.empty(static_cast<u32>(*peer))) {
            split_to_singles(vh, sp, pkt, 0);
            return;
        }
        u32 const cap = std::max<u32>(e, static_cast<u32>(sp.inner.payload_offset() + vh.gso_size));
        usize const full = io::padded_length(sp.inner.payload_offset() + vh.gso_size, cap) +
                           proto::data_header_size + crypto::aead_tag_size;
        usize const per_msg = std::min(gso_max_segments, gso_max_bytes / full);
        usize first = 0;
        while (first < count) {
            auto const out = pool_.alloc_bytes(SizeClass::large);
            if (!out) {
                counters().pool_large_exhausted.add();
                counters().udp_send_error.add(count - first);
                return;
            }
            std::span<u8> const room =
                out->bytes.subspan(tx_offset, std::min(per_msg * full, gso_max_bytes));
            auto const n = io::segment(csum_, vh, sp, pkt, layout(cap), first, room,
                                       std::span(segs_).first(per_msg));
            if (!n || *n == 0) {
                pool_.free(out->id);
                counters().malformed.add(count - first);
                return;
            }
            for (usize k = 0; k < *n; ++k) {
                io::Segment const& g = segs_.at(k);
                tx_pkt_.at(k) = TxPacket{
                    .buffer = room.subspan(g.offset, proto::data_header_size + g.padded_len +
                                                         crypto::aead_tag_size),
                    .inner_len = static_cast<u32>(g.inner_len),
                    .wire_len = 0};
            }
            auto const b = reserve(*peer, *n);
            if (b.keypair == nullptr) {
                // No usable keypair: the rest goes the single-packet way,
                // which stages it and asks for a handshake.
                pool_.free(out->id);
                split_to_singles(vh, sp, pkt, first);
                return;
            }
            if (offload_) {
                submit_tx(*peer, b, *to, *n, true, cap, [&](usize) { return out->id; });
                first += *n;
                continue;
            }
            seal_block(b, std::span(tx_pkt_).first(*n), cap);
            note_sent(*peer, *n);
            usize total = 0;
            for (usize k = 0; k < *n; ++k) {
                total += tx_pkt_.at(k).wire_len;
            }
            queue_message(*to,
                          TxEntry{.buf = out->id,
                                  .length = static_cast<u32>(total),
                                  .dest = 0,
                                  .offset = tx_offset,
                                  .gso = static_cast<u16>(*n > 1 ? tx_pkt_.at(0).wire_len : 0)});
            first += *n;
        }
    }

    // Feature 6 §4 for a super-packet whose segments exceed E: TCP is re-cut
    // to fit (`vh` and `sp` change), UDP dropped with a PTB or sent whole.
    // Empty if dropped; else whether a PTB is due.
    [[nodiscard]] std::optional<bool> fit_superpacket(io::VnetHdr& vh, io::SuperPacket& sp,
                                                      std::span<u8 const> pkt, u32 path) noexcept
    {
        u32 const e = path_e(path, rt_.mtu);
        usize const count = sp.count;
        if (sp.inner.payload_offset() + vh.gso_size <= e) {
            return false;
        }
        bool const probing = (path & path_probing) != 0;
        if (vh.gso_type != io::vnet::gso_udp_l4 && e > sp.inner.payload_offset()) {
            vh.gso_size = static_cast<u16>(e - sp.inner.payload_offset());
            auto const re = io::plan_segments(vh, pkt);
            if (!re) {
                counters().inner_bad.add(count);
                return std::nullopt;
            }
            sp = *re;
            counters().tx_recut_tcp.add();
            return !probing;
        }
        if (over_mtu_drop(first_segment(vh, sp, pkt), probing)) {
            counters().tx_over_mtu_dropped.add(count);
            ptb_for_first(vh, sp, pkt, e);
            return std::nullopt;
        }
        counters().tx_over_mtu_fragmented.add(count);
        return false;
    }

    // The first segment's inner bytes: what §4's table looks at.
    [[nodiscard]] static std::span<u8 const> first_segment(io::VnetHdr const& vh,
                                                           io::SuperPacket const& sp,
                                                           std::span<u8 const> pkt) noexcept
    {
        return pkt.first(std::min(pkt.size(), sp.inner.payload_offset() + vh.gso_size));
    }

    // §4.1: a PTB quoting the super-packet's first segment with its lengths
    // corrected, cut into a stack buffer.
    void ptb_for_first(io::VnetHdr const& vh, io::SuperPacket const& sp, std::span<u8 const> pkt,
                       u32 e) noexcept
    {
        std::array<u8, max_mtu + proto::data_min_size + proto::padding_multiple> room{};
        std::array<io::Segment, 1> seg{};
        auto const n = io::segment(csum_, vh, sp, pkt, layout(rt_.mtu), 0, room, seg);
        if (n && *n == 1) {
            send_ptb(
                std::span(room).subspan(seg[0].offset + proto::data_header_size, seg[0].inner_len),
                e);
        }
    }

    // Segments [first, count) of a super-packet, each into a Small buffer,
    // then through route_and_send.
    void split_to_singles(io::VnetHdr const& vh, io::SuperPacket const& sp, std::span<u8 const> pkt,
                          usize first) noexcept
    {
        tun_n_ = 0;
        for (usize i = first; i < sp.count; ++i) {
            if (tun_n_ == batch) {
                route_and_send(tun_n_);
                tun_n_ = 0;
            }
            auto const b = pool_.alloc_bytes(SizeClass::small);
            if (!b) {
                counters().pool_exhausted.add();
                counters().udp_send_error.add(sp.count - i);
                break;
            }
            std::array<io::Segment, 1> seg{};
            auto const n =
                io::segment(csum_, vh, sp, pkt, layout(rt_.mtu), i,
                            b->bytes.subspan(tx_offset, rt::small_stride - tx_offset), seg);
            if (!n || *n != 1) {
                counters().malformed.add();
                pool_.free(b->id);
                continue;
            }
            tun_buf_.at(tun_n_) = b->id;
            tun_data_.at(tun_n_) = b->bytes.data();
            tun_len_.at(tun_n_) = static_cast<u32>(seg[0].inner_len);
            ++tun_n_;
        }
        route_and_send(tun_n_);
        tun_n_ = 0;
    }

    // Queues one prepared message (its destination filled in here).
    void queue_message(sockaddr_in6 const& to, TxEntry e) noexcept
    {
        if (tx_n_ == tx_.size()) {
            flush_sends();
        }
        if (tx_n_ == tx_.size()) {
            counters().udp_send_error.add(e.gso != 0 ? (e.length + e.gso - 1) / e.gso : 1);
            pool_.free(e.buf);
            return;
        }
        e.dest = add_dest(to);
        if (e.gso != 0) {
            counters().tx_gso_messages.add();
        }
        tx_.at(tx_n_++) = e;
    }

    // --- rare events to control -------------------------------------------

    // Feature 3 §6.2 (wake.hpp): stores a changed activity tick, then takes
    // the wake bit for it if control asked for one.
    void touch(PeerActivity& act, std::atomic<u32>& field, u32 tick, PeerId peer, u8 bit) noexcept
    {
        touch_activity(field, act.wake, tick, bit,
                       [&]() noexcept { return event(WorkerEventKind::activity, peer, bit); });
    }

    void want_handshake(PeerId peer, WantReason why) noexcept
    {
        engine::want_handshake(peers().activity(peer).handshake_wanted, [&]() noexcept {
            return event(WorkerEventKind::handshake_wanted, peer, static_cast<u8>(why));
        });
    }

    // The TUN queue failed (the interface was deleted, say): stop reading
    // it, whose error would wake epoll forever, and let control stop the
    // engine (decision 0048).
    void lose_tun(os::Error const& e) noexcept
    {
        if (tun_lost_) {
            return;
        }
        tun_lost_ = true;
        STYX_ASSERT(epoll_.remove(slot_.tun.get()).has_value());
        slot_.tun_lost.store(e.code, std::memory_order_release);
        rt_.control_bell->ring();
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

    void pause_udp(bool large = false) noexcept { pause(udp_paused_, large); }
    void pause_tun(bool large = false) noexcept { pause(tun_paused_, large); }
    void pause(bool& paused, bool large) noexcept
    {
        if (!paused) {
            paused = true;
            counters().pool_exhausted.add();
            if (large) {
                counters().pool_large_exhausted.add();
            }
            (void)event(WorkerEventKind::pool_exhausted, PeerId{0}, 0);
        }
    }

    // Applies the interest changes the wakeup decided: EPOLLOUT while a
    // send tail waits; sources paused for want of buffers come back once
    // buffers have returned.
    void update_interest() noexcept
    {
        if (pool_.available(SizeClass::small) > 0) {
            // With GRO a receive needs R Large buffers too (§8.4).
            udp_paused_ = udp_paused_ && gro_ && pool_.available(SizeClass::large) < gro_batch;
            // With the virtio-net header a TUN read needs two Large
            // buffers too (§8.4).
            tun_paused_ = tun_paused_ && vnet_ && pool_.available(SizeClass::large) < 2;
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
        if (tun_events != tun_events_ && !tun_lost_) {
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
    std::vector<u16> refs_; // per buffer: its receive, its packets in jobs or waiting for the TUN
    MonoTime now_{};

    // Feature 5 receive pipeline (§2 to §5).
    RxPipe& rxp_ = slot_.rx;
    bool offload_ = rt_.workers > 1 || forced_pipeline(); // else every job runs inline
    // Slots one peer may hold while helpers have its jobs (0058, 0059).
    // 0060 (provisional): 0059's share of 8 full jobs per table, counted in packets.
    usize rx_peer_packets_ = rt_.workers > 1 ? rx_slots / 4 * rx_job_min : ~usize{0};
    usize tx_peer_packets_ = rt_.workers > 1 ? tx_slots / 4 * tx_job_max : ~usize{0};
    usize peer_slots_ = rt_.workers > 1 ? rx_slots / 4 * 3 : rx_slots;
    u32 stalled_peer_ = no_peer; // timed out at its share; drops without waiting
    u32 rx_open_ = no_slot;      // the job stage 1 is filling
    u32 rx_open_peer_ = no_peer;
    usize rx_queued_ = 0;   // jobs pushed since the deque was last emptied
    u32 in_peer_ = no_peer; // stage 1's last peer, this wakeup
    bool in_owned_ = false;
    u32 victim_ = 0;
    bool stole_ = false;     // ran another worker's job: look for more before sleeping
    bool pulling_ = false;   // 0064: counted in rt_.pulling
    bool push_mode_ = false; // 0064: under load, queued jobs stay for helpers
    bool take_back_ = false; // 0064: run own jobs this pass (nobody pulls)
    usize pass_queued_ = 0;  // jobs pushed this pass
    i64 rx_top_ = -1;        // deque tops at the last trim
    i64 tx_top_ = -1;
    u32 load_passes_ = 0; // passes running that pushed a job
    // Feature 5 send pipeline (§2, §5.2): each slot's buffers and destination.
    TxPipe& txp_ = slot_.tx;
    std::array<std::array<BufId, tx_job_max>, tx_slots> tx_slot_buf_{};
    std::array<sockaddr_in6, tx_slots> tx_slot_to_{};
    usize tx_queued_ = 0;           // send jobs pushed since the deque was last emptied
    u32 tx_stalled_peer_ = no_peer; // as stalled_peer_, for sends
    std::array<std::array<BufId, rx_job_min>, rx_slots> item_buf_{};
    std::array<std::array<sockaddr_in6, rx_job_min>, rx_slots> slot_src_{}; // a job's sources
    std::array<std::array<u8, rx_job_min>, rx_slots> item_src_{};           // each packet's
    sockaddr_in6 const* last_from_ = nullptr; // the open job's last source, this drain
    usize src_n_ = 0;
    std::optional<session::RcuReadLock> rx_hold_; // keeps open slots' keypairs across epoll_wait

    // Receive scratch.
    std::array<mmsghdr, batch> rx_msg_{};
    std::array<iovec, batch> rx_iov_{}; // NOLINT(misc-include-cleaner): see the include
    std::array<sockaddr_in6, batch> rx_addr_{};
    std::array<BufId, batch> rx_buf_{};
    std::array<Delivery, rx_slots * rx_job_min> deliver_{};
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
    u32 ptb_tokens_ = ptb_burst; // Feature 6 §4.1
    i64 ptb_refill_ns_ = 0;
    std::array<TxEntry, 2 * batch> tx_{};
    std::array<mmsghdr, 2 * batch> tx_msg_{};
    std::array<iovec, 2 * batch> tx_iov_{}; // NOLINT(misc-include-cleaner): see the include
    usize tx_n_ = 0;
    std::array<sockaddr_in6, 2 * batch> tx_dest_{}; // the destinations tx_ entries name
    usize tx_dest_n_ = 0;
    bool want_writable_ = false;
    sockaddr_in6 endpoint_cache_{};
    u32 endpoint_cache_peer_ = no_peer;
    u32 path_cache_ = 0;    // the cached peer's path word
    io::InnerRun rx_run_{}; // the last inner run seen; any value is safe (0057)
    u32 rx_peer_ = no_peer; // commit_one's last peer, this wakeup
    PeerActivity* rx_act_ = nullptr;

    bool udp_paused_ = false;
    bool tun_paused_ = false;

    // Feature 4.
    bool vnet_ = rt_.io.vnet_hdr;
    bool gso_ = rt_.io.udp_gso; // turned off for good on a refused UDP_SEGMENT
    bool tun_lost_ = false;     // the TUN queue failed and left the epoll set (0048)
    bool gro_ = rt_.io.udp_gro;
    io::Coalescer coalescer_{io::CoalescerConfig{
        .udp = (rt_.io.tun_offloads & (os::tun_offload::uso4 | os::tun_offload::uso6)) ==
               (os::tun_offload::uso4 | os::tun_offload::uso6),
        .single_flags = 0}};
    TunSink tun_sink_{slot_.tun.get(), slot_.counters};
    std::array<BufId, rx_slots * rx_job_min> release_{}; // references the coalescer's packets hold
    usize release_n_ = 0;
    std::array<mmsghdr, gro_batch> gro_msg_{};
    std::array<std::array<iovec, 2>, gro_batch> gro_iov_{}; // NOLINT(misc-include-cleaner)
    std::array<BufId, gro_batch> gro_large_{};
    std::array<std::array<u8, os::gro_cmsg_space>, gro_batch> gro_ctl_{};
    io::CsumKernels csum_ = io::select_csum();
    usize tun_n_ = 0; // single packets read this wakeup, waiting for route_and_send
    std::array<io::Segment, gso_max_segments> segs_{};
    std::array<std::array<u8, os::gso_cmsg_space>, 2 * batch> tx_ctl_{};
    std::array<mmsghdr, gso_max_segments> split_msg_{};
    std::array<iovec, gso_max_segments>
        split_iov_{}; // NOLINT(misc-include-cleaner): see the include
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
