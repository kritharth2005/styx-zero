#include "styx/engine/control.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/engine/config.hpp"
#include "styx/engine/exit_code.hpp"
#include "styx/engine/inject.hpp" // IWYU pragma: keep (empty unless STYX_FAULT_POINTS)
#include "styx/engine/lifecycle_driver.hpp"
#include "styx/engine/liveness.hpp"
#include "styx/engine/log.hpp"
#include "styx/engine/path_driver.hpp"
#include "styx/engine/peers.hpp"
#include "styx/engine/runtime.hpp"
#include "styx/engine/shared.hpp"
#include "styx/engine/tx_pipeline.hpp"
#include "styx/lifecycle/automaton.hpp"
#include "styx/lifecycle/constants.hpp"
#include "styx/lifecycle/events.hpp"
#include "styx/os/epoll.hpp"
#include "styx/os/error.hpp"
#include "styx/os/poll.hpp"
#include "styx/os/rtnl.hpp"
#include "styx/os/sd_notify.hpp"
#include "styx/os/signals.hpp"
#include "styx/os/timerfd.hpp"
#include "styx/os/udp.hpp"
#include "styx/pmtu/automaton.hpp"
#include "styx/proto/constants.hpp"
#include "styx/proto/messages.hpp"
#include "styx/rt/clock.hpp"
#include "styx/rt/push_result.hpp"
#include "styx/rt/timer_wheel.hpp"
#include "styx/session/handshake.hpp"
#include "styx/session/keypair.hpp"
#include "styx/session/rcu.hpp"
#include "styx/session/sessions.hpp"

#include <netinet/in.h>
#include <signal.h> // NOLINT(modernize-deprecated-headers): SIGHUP is POSIX
#include <sys/epoll.h>
#include <urcu/urcu-memb.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <csignal>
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
u32 churn_every_s = 0;           // NOLINT(*-avoid-non-const-global-variables): test switch
u32 churn_count = 0;             // NOLINT(*-avoid-non-const-global-variables): 0: no end
u32 hello_every_s = 0;           // NOLINT(*-avoid-non-const-global-variables): test switch
u32 fixed_path = 0;              // NOLINT(*-avoid-non-const-global-variables): test switch
u32 pmtu_raise_s = 0;            // NOLINT(*-avoid-non-const-global-variables): test switch
bool path_change_on_hup = false; // NOLINT(*-avoid-non-const-global-variables): test switch
#endif

namespace {

constexpr u64 tag_signal = 0;
constexpr u64 tag_bell = 1;
constexpr u64 tag_timer = 2;
// Events of one kind logged with their time; the rest are counted (the
// summary has the totals). As the Feature 1 test peer does.
constexpr u64 logged_per_kind = 3;
// Feature 6 §1: outer IP + UDP headers; the smallest HIGH; peers checked a second.
constexpr u32 outer_v4 = 28;
constexpr u32 outer_v6 = 48;
constexpr u32 min_high = 576;
constexpr usize paths_per_second = 16;
constexpr u64 logged_ptb = 20;

std::string_view drop_name(session::DropReason r) noexcept
{
    using R = session::DropReason;
    switch (r) {
    case R::malformed:
        return "malformed";
    case R::bad_mac1:
        return "bad_mac1";
    case R::rate_limited:
        return "rate_limited";
    case R::decryption_failed:
        return "decryption_failed";
    case R::all_zero_dh:
        return "all_zero_dh";
    case R::unknown_peer:
        return "unknown_peer";
    case R::stale_timestamp:
        return "stale_timestamp";
    case R::flood:
        return "flood";
    case R::unknown_index:
        return "unknown_index";
    case R::no_index:
        return "no_index";
    case R::no_keypair:
        return "no_keypair";
    case R::refused:
        return "refused";
    }
    return "?";
}

constexpr std::array<std::string_view, rx_drop_kinds> rx_drop_names = {
    "rx_drop_malformed",   "rx_drop_unknown_index",    "rx_drop_expired",    "rx_drop_replay",
    "rx_drop_auth_failed", "rx_drop_bad_inner_packet", "rx_drop_not_allowed"};

// The worker counters the stats poll reports as "drop" events. Staged
// packets dropped to make room keep the Feature 1 peer's name.
struct DropCounter {
    std::string_view name;
    Counter WorkerCounters::* field;
};
constexpr std::array<DropCounter, 12> drop_counters = {{
    {.name = "misrouted", .field = &WorkerCounters::misrouted},
    {.name = "malformed", .field = &WorkerCounters::malformed},
    {.name = "no_route", .field = &WorkerCounters::no_route},
    {.name = "no_endpoint", .field = &WorkerCounters::no_endpoint},
    {.name = "queue_full_drop", .field = &WorkerCounters::staged_dropped},
    {.name = "staged_dropped_removed", .field = &WorkerCounters::staged_dropped_removed},
    {.name = "udp_send_error", .field = &WorkerCounters::udp_send_error},
    {.name = "tun_write_drop", .field = &WorkerCounters::tun_write_drop},
    {.name = "handshake_ring_full", .field = &WorkerCounters::handshake_ring_full},
    {.name = "events_dropped", .field = &WorkerCounters::events_dropped},
    {.name = "vnet_bad", .field = &WorkerCounters::vnet_bad},
    {.name = "inner_bad", .field = &WorkerCounters::inner_bad},
}};

u64 sum(Runtime const& rt, Counter WorkerCounters::* f) noexcept
{
    u64 n = 0;
    for (auto const& w : rt.worker_slots) {
        n += (w->counters.*f).get();
    }
    return n;
}
u64 socket_drops_total(Runtime const& rt) noexcept
{
    u64 n = 0;
    for (auto const& w : rt.worker_slots) {
        n += w->socket_drops.total.get();
    }
    return n;
}
u64 sum_rx_drop(Runtime const& rt, usize i) noexcept
{
    u64 n = 0;
    for (auto const& w : rt.worker_slots) {
        n += w->counters.rx_drop.at(i).get();
    }
    return n;
}

} // namespace

class Control final : public DriverIo, public PathIo {
public:
    Control(Runtime& r, os::SignalFd const& signals, os::TimerFd timer, os::Epoll epoll,
            MonoTime now)
        : rt_(r)
        , signals_(signals)
        , timer_(std::move(timer))
        , epoll_(std::move(epoll))
        , wheel_(now, &Control::on_jump, this)
        , stats_(&Control::on_stats, this)
        , lifecycle_(*r.peers, wheel_, *this)
        , path_(r.peers->size(), wheel_, *this)
        , ctl_buf_(session::SessionTable::tx_buffer_size(r.mtu))
        , high_(r.peers->size(), 0)
        , socket_polls_(r.workers)
        , liveness_(1 + r.workers)
        , samples_(1 + r.workers)
        , notify_socket_(os::notify_socket_from_env())
        , slots_(r.peers->size(), SlotState::free)
        , reclaim_(std::make_unique<Reclaim[]>(r.peers->size())) // NOLINT(*-avoid-c-arrays)
        , traffic_(r.workers)
        , traffic_seen_(r.workers)
    {
        std::fill_n(slots_.begin(), r.configured_peers, SlotState::present);
    }
    ~Control() override
    {
        wheel_.cancel(stats_);
        if (draining_ > 0) {
            urcu_memb_barrier(); // the grace callbacks write reclaim_
        }
    }
    Control(Control const&) = delete;
    Control& operator=(Control const&) = delete;
    Control(Control&&) = delete;
    Control& operator=(Control&&) = delete;

    [[nodiscard]] bool add_sources() const noexcept
    {
        return epoll_.add(signals_.fd(), EPOLLIN, tag_signal).has_value() &&
               epoll_.add(rt_.control_bell->fd(), EPOLLIN, tag_bell).has_value() &&
               epoll_.add(timer_.fd(), EPOLLIN, tag_timer).has_value();
    }

    int loop() noexcept
    {
        MonoTime const start = rt::clock_now();
        wheel_.start(stats_, MonoTime{start.ns + ns_per_s});
        lifecycle_.start(rt_.configured_peers, start);
        start_paths(start);
        std::array<epoll_event, 3> ev{};
        std::optional<MonoTime> armed;
        int timeout = 0;
        for (;;) {
            auto const next = wheel_.next_event();
            if (next != armed) {
                if (next) {
                    timer_.arm_at(*next);
                } else {
                    timer_.disarm();
                }
                armed = next;
            }
            auto const n = epoll_.wait(ev, timeout);
            STYX_ASSERT(n.has_value());
            for (usize i = 0; i < *n; ++i) {
                u64 const tag = ev.at(i).data.u64; // NOLINT(*-union-access): the epoll API
                if (tag == tag_signal) {
                    if (auto const code = on_signal()) {
                        return *code;
                    }
                } else if (tag == tag_bell) {
                    (void)rt_.control_bell->drain();
                } else {
                    (void)timer_.drain();
                }
            }
            MonoTime const now = rt::clock_now();
            drain_rings(now);
            if (auto const code = tun_lost()) {
                return *code;
            }
            wheel_.advance(now);
            // Sleep only if every ring is still empty after announcing it.
            bool idle = rt_.handshake_results->empty_before_sleep();
            for (auto const& w : rt_.worker_slots) {
                idle = w->events.empty_before_sleep() && idle;
            }
            timeout = idle ? -1 : 0;
        }
    }

    // --- run-time peers (Feature 5 §6.3, A2) ---------------------------------

    // Adds `pc` in a free slot owned by the worker with the least traffic over
    // the last second (ties: lowest id). Empty if its key is in use or no slot
    // is free; a low-order key is refused later, by the handshake thread.
    // Until a control socket exists (A2), only the testhooks churn calls it.
    [[maybe_unused]] std::optional<PeerId> add_peer(PeerConfig const& pc, MonoTime now) noexcept
    {
        PeerTable const& peers = *rt_.peers;
        for (usize i = 0; i < slots_.size(); ++i) {
            if (slots_[i] == SlotState::present &&
                peers.immutable(PeerId{static_cast<u32>(i)}).public_key == pc.public_key) {
                return std::nullopt;
            }
        }
        auto const slot = free_slot();
        if (!slot) {
            return std::nullopt;
        }
        slots_.at(static_cast<usize>(*slot)) = SlotState::present;
        if (!configure_slot(rt_, *slot, pc, now)) {
            remove_peer(*slot, now);
            return std::nullopt;
        }
        queue_request(*slot, RequestKind::add_peer);
        lifecycle_.configure(*slot, now);
        high_.at(static_cast<usize>(*slot)) = 0;
        refresh_path(*slot, now);
        log_event("peer-added", {"peer=", Num(static_cast<u32>(*slot))});
        return slot;
    }

    // Unpublishes the peer (disabled, prefixes and handshake gone, keypairs
    // retired to call_rcu); its slot is free again after a grace period.
    bool remove_peer(PeerId peer, MonoTime now) noexcept
    {
        auto const i = static_cast<usize>(peer);
        if (i >= slots_.size() || slots_[i] != SlotState::present) {
            return false;
        }
        rt_.peers->control(peer).removed.store(1, std::memory_order_relaxed);
        (void)lifecycle_.set_intent(peer, lifecycle::Intent::disabled, now);
        path_.disable(peer, now);
        rt_.sessions->remove_allowed_ips(peer);
        queue_request(peer, RequestKind::remove_peer);
        slots_[i] = SlotState::draining;
        reclaim_[i].done.store(false, std::memory_order_relaxed);
        ++draining_;
        urcu_memb_call_rcu(&reclaim_[i].head, &Control::on_grace);
        log_event("peer-removed", {"peer=", Num(static_cast<u32>(peer))});
        return true;
    }

    // --- DriverIo (feature 3 §6) ---------------------------------------------

    void request(HandshakeRequest const& req) noexcept override
    {
        auto const r = rt_.requests->try_push_notify(req);
        STYX_ASSERT(r != rt::PushResult::full); // deduplicated per (peer, kind): cannot fill
        if (r == rt::PushResult::pushed_wake) {
            rt_.handshake_bell->ring();
        }
    }

    void ring_workers() noexcept override { rt_.ring_workers(); }

    // Feature 6 §6: probing starts when the peer connects, not at each rekey.
    void on_transition(PeerId peer, lifecycle::Event e, MonoTime now) noexcept override
    {
        if (e == lifecycle::Event::up) {
            path_.connected(peer, now);
        }
    }

    void fill_random(std::span<u8> out) noexcept override { rt_.rng->fill(out); }

    lifecycle::Keys keys(PeerId peer, MonoTime now) noexcept override
    {
        session::RcuReadLock const lock;
        session::Keypair const* k = rt_.sessions->slots(peer).current;
        if (k == nullptr) {
            return {};
        }
        return lifecycle::Keys{.usable = now - k->created < lifecycle::reject_after_time_ns &&
                                         k->send_counter.load(std::memory_order_relaxed) <
                                             proto::reject_after_messages,
                               .created = k->created,
                               .we_initiated = k->we_initiated};
    }

    bool send_keepalive(PeerId peer, sockaddr_in6 const& to, std::string_view why) noexcept override
    {
        session::TxPacket pkt{.buffer = std::span(keepalive_), .inner_len = 0, .wire_len = 0};
        MonoTime const now = rt::clock_now();
        {
            session::RcuReadLock const lock;
            // Reserve and seal as the workers do, so the nonce log sees it (§11.2).
            auto const b = rt_.sessions->reserve(peer, 1, now);
            if (b.keypair == nullptr) {
                return false;
            }
            seal_block(b, std::span(&pkt, 1), rt_.mtu);
        }
        u32 const owner = rt_.peers->immutable(peer).owner;
        if (!os::send_one(rt_.worker(owner).udp.get(), std::span(keepalive_).first(pkt.wire_len),
                          to)) {
            return false;
        }
        store_tick(rt_.peers->activity(peer).last_tx, tick_of(now));
        if (++keepalives_tx_ <= logged_per_kind * 4) {
            log_event("keepalive-tx", {"why=", why, " peer=", Num(static_cast<u32>(peer))});
        }
        return true;
    }

    // --- PathIo (Feature 6 §5, §6) -------------------------------------------

    // Sealed with the plaintext's own size as the padding cap: a probe is
    // exactly its size, and §5's validator wants no padding.
    bool send_ctl(PeerId peer, proto::CtlMessage const& m, bool df) noexcept override
    {
        sockaddr_in6 const to = rt_.peers->endpoint(peer).load();
        if (to.sin6_family == 0) {
            return false;
        }
        usize const n = proto::write_ctl(std::span(ctl_buf_).subspan(proto::data_header_size), m);
        if (n == 0) {
            return false;
        }
        session::TxPacket pkt{
            .buffer = std::span(ctl_buf_), .inner_len = static_cast<u32>(n), .wire_len = 0};
        MonoTime const now = rt::clock_now();
        {
            session::RcuReadLock const lock;
            auto const b = rt_.sessions->reserve(peer, 1, now);
            if (b.keypair == nullptr) {
                return false;
            }
            seal_block(b, std::span(&pkt, 1), static_cast<u32>(n));
        }
        int const fd = rt_.worker(rt_.peers->immutable(peer).owner).udp.get();
        auto const wire = std::span<u8 const>(ctl_buf_).first(pkt.wire_len);
        if (!(df ? os::send_df(fd, wire, to) : os::send_one(fd, wire, to))) {
            return false;
        }
        // §5: a keepalive for the timers; never data.
        store_tick(rt_.peers->activity(peer).last_tx, tick_of(now));
        return true;
    }

    void publish_path(PeerId peer, u16 e, bool probing) noexcept override
    {
        u32 const word = path_word(e, probing, rt_.mtu);
        if (rt_.peers->control(peer).path.exchange(word, std::memory_order_relaxed) != word) {
            log_event("path", {"peer=", Num(static_cast<u32>(peer)),
                               " e=", Num(word & (path_probing - 1))});
        }
    }

    // The PeerControl::path word; testhooks may fix it (M2 gate).
    [[nodiscard]] static u32 path_word(u16 e, bool probing, [[maybe_unused]] u32 tun_mtu) noexcept
    {
#if STYX_FAULT_POINTS
        if (fixed_path != 0) {
            return std::min(fixed_path, tun_mtu);
        }
#endif
        return e | (probing ? path_probing : 0U);
    }

    pmtu::Observed observe_path(PeerId peer, MonoTime now) noexcept override
    {
        u32 const tick = rt_.peers->activity(peer).last_data_tx.load(std::memory_order_relaxed);
        // The end of the tick: data in the same tick as a phase change counts as after it.
        MonoTime const tx{time_of_tick(now, tick).ns + (i64{1} << rt::timer_tick_shift) - 1};
        return {.session = keys(peer, now).usable, .tx_data = tx};
    }

    u64 random_token() noexcept override
    {
        std::array<u8, sizeof(u64)> b{};
        rt_.rng->fill(b);
        u64 t = 0;
        std::memcpy(&t, b.data(), sizeof t);
        return t;
    }

    // §8: one line per configured peer.
    void log_paths() const noexcept
    {
        for (usize i = 0; i < slots_.size(); ++i) {
            if (slots_[i] != SlotState::present) {
                continue;
            }
            PeerId const p{static_cast<u32>(i)};
            pmtu::State const& s = path_.state(p);
            PathCounters const& c = path_.counters(p);
            log_event("path-summary",
                      {"peer=", Num(i), " phase=", pmtu::phase_name(s.phase), " e=", Num(s.e),
                       " probes=", Num(c.probes), " losses=", Num(c.losses),
                       " blackholes=", Num(c.blackholes), " acks_sent=", Num(c.acks_sent),
                       " acks_limited=", Num(c.acks_limited)});
        }
    }

    [[nodiscard]] LifecycleDriver const& lifecycle() const noexcept { return lifecycle_; }

private:
    // An exit code when the engine is to stop.
    std::optional<int> on_signal() noexcept
    {
        auto const signo = signals_.wait();
        STYX_ASSERT(signo.has_value());
        if (*signo == SIGHUP) {
#if STYX_FAULT_POINTS
            if (path_change_on_hup) {
                log_event("path-change");
                on_path_change(wheel_.now());
                return std::nullopt;
            }
#endif
            log({"SIGHUP ignored"}); // reload belongs to a later feature (§8.2)
            return std::nullopt;
        }
        log({*signo == SIGTERM ? "stopping on SIGTERM" : "stopping on SIGINT"});
        return exit_ok;
    }

    // Decision 0048: a worker's TUN queue failed, so packets can no longer
    // flow; stop with a failure for systemd to restart the engine.
    std::optional<int> tun_lost() noexcept
    {
        for (auto const& w : rt_.worker_slots) {
            int const code = w->tun_lost.load(std::memory_order_acquire);
            if (code != 0) {
                os::Error const e{.call = "read tun", .code = code};
                log({"stopping: styx-w", Num(w->id),
                     " lost its TUN queue (read tun: ", os::describe(e), ")"});
                return exit_failure;
            }
        }
        return std::nullopt;
    }

    void drain_rings(MonoTime now) noexcept
    {
        HandshakeResult res;
        while (rt_.handshake_results->try_pop(res)) {
            on_result(res, now);
        }
        for (auto const& w : rt_.worker_slots) {
            WorkerEvent e;
            while (w->events.try_pop(e)) {
                on_worker_event(*w, e, now);
            }
        }
    }

    void on_result(HandshakeResult const& r, MonoTime now) noexcept
    {
        Num const peer(r.peer);
        switch (r.kind) {
        case HandshakeEvent::initiation_sent:
            log_event("initiation-sent", {"peer=", peer});
            break;
        case HandshakeEvent::initiation_failed:
            log_event("initiation-failed", {"peer=", peer});
            break;
        case HandshakeEvent::seen:
            break;
        case HandshakeEvent::responded:
            log_event("responded", {"peer=", peer});
            break;
        case HandshakeEvent::established:
            log_event("established", {"peer=", peer});
            break;
        case HandshakeEvent::cookie_reply_sent:
            if (++cookie_replies_ <= logged_per_kind) {
                log_event("cookie-reply-sent");
            }
            break;
        case HandshakeEvent::cookie_stored:
            log_event("cookie-stored", {"peer=", peer});
            break;
        case HandshakeEvent::peer_added:
            if (r.detail != 0) {
                log_event("peer-refused", {"peer=", peer, " reason=low-order or duplicate key"});
                (void)remove_peer(PeerId{r.peer}, now);
            }
            break;
        case HandshakeEvent::dropped:
            if (++handshake_drops_ <= logged_per_kind) {
                log_event("handshake-drop",
                          {"reason=", drop_name(static_cast<session::DropReason>(r.detail))});
            }
            break;
        }
        lifecycle_.on_handshake_result(r, now);
    }

    void on_worker_event(WorkerSlot const& w, WorkerEvent const& e, MonoTime now) noexcept
    {
        switch (e.kind) {
        case WorkerEventKind::handshake_wanted:
            if (static_cast<WantReason>(e.detail) != WantReason::staged) {
                log_event("rekey-wanted",
                          {"peer=", Num(e.peer),
                           static_cast<WantReason>(e.detail) == WantReason::rekey_on_send
                               ? " on=send"
                               : " on=receive"});
            }
            break;
        case WorkerEventKind::endpoint_changed:
            log_event("endpoint-changed", {"peer=", Num(e.peer), " worker=", Num(w.id)});
            refresh_path(PeerId{e.peer}, now, true);
            break;
        case WorkerEventKind::promoted:
            log_event("promoted", {"peer=", Num(e.peer), " worker=", Num(w.id)});
            break;
        case WorkerEventKind::ctl:
            path_.on_ctl(
                PeerId{e.peer},
                {.kind = static_cast<proto::CtlKind>(e.detail), .size = e.size, .token = e.token},
                now);
            break;
        case WorkerEventKind::pool_exhausted:
            log_event("pool-exhausted", {"worker=", Num(w.id)});
            break;
        case WorkerEventKind::activity:
            break;
        }
        lifecycle_.on_worker_event(e, now);
    }

    // Once a second: report new drops and received keepalives from the
    // workers' counters (they never log).
    static void on_stats(void* ctx, MonoTime now) noexcept
    {
        auto& self = *static_cast<Control*>(ctx);
        self.sample_traffic();
        self.reclaim_slots();
#if STYX_FAULT_POINTS
        self.churn(now);
        self.send_hellos(now);
#endif
        self.poll_counters();
        self.poll_socket_drops();
        self.poll_tun_drops();
        self.check_liveness(now);
        self.lifecycle_.sweep(now);
        self.refresh_paths(now); // after the sweep: netlink round trips (0072)
        self.wheel_.start(self.stats_, MonoTime{now.ns + ns_per_s});
    }

    // §8.3: once a second, every other thread's heartbeat and pending work;
    // a stuck thread aborts the process. After a passing check, WATCHDOG=1
    // to systemd: a stuck control thread stops sending it.
    void check_liveness(MonoTime now) noexcept
    {
        samples_[0] = ThreadSample{
            .beats = rt_.handshake_heartbeat.beats.get(),
            .pending = rt_.handshake_jobs->has_pending() || rt_.requests->has_pending() ||
                       os::any_ready(std::array{
                           os::Watch{.fd = rt_.handshake_bell->fd(), .events = EPOLLIN}})};
        for (u32 i = 0; i < rt_.workers; ++i) {
            // A worker's pending work is what it waits for: the doorbell,
            // and its sources' current interest (§5.3 pauses set some aside).
            WorkerSlot const& w = rt_.worker(i);
            std::array const watches{
                os::Watch{.fd = w.udp.get(),
                          .events = w.heartbeat.udp_interest.load(std::memory_order_relaxed)},
                os::Watch{.fd = w.tun.get(),
                          .events = w.heartbeat.tun_interest.load(std::memory_order_relaxed)},
                os::Watch{.fd = w.doorbell.fd(), .events = EPOLLIN}};
            samples_[1 + i] =
                ThreadSample{.beats = w.heartbeat.beats.get(), .pending = os::any_ready(watches)};
        }
        if (auto const stuck = liveness_.check(now, samples_)) {
            if (*stuck == 0) {
                log({"liveness: styx-hs has had pending work and no progress for 5 s"});
            } else {
                log({"liveness: styx-w", Num(*stuck - 1),
                     " has had pending work and no progress for 5 s"});
            }
            std::abort();
        }
        if (!notify_socket_.empty()) {
            if (auto r = os::sd_notify(notify_socket_, "WATCHDOG=1"); !r && !watchdog_failed_) {
                watchdog_failed_ = true; // logged once; systemd acts on the silence
                log_error("watchdog", r.error());
            }
        }
    }

    void poll_counters() noexcept
    {
        u64 const ka = sum(rt_, &WorkerCounters::rx_keepalive);
        if (ka > keepalives_rx_ && keepalive_rx_logged_ < logged_per_kind) {
            ++keepalive_rx_logged_;
            log_event("keepalive-rx", {"n=", Num(ka)});
        }
        keepalives_rx_ = ka;
        // Feature 6 §8: when PTBs were written, to the second (the tests order it
        // against the phase lines); the first few changes only.
        u64 const ptb = sum(rt_, &WorkerCounters::ptb_sent);
        if (ptb > ptb_seen_ && ptb_logged_ < logged_ptb) {
            ++ptb_logged_;
            log_event("ptb-sent", {"n=", Num(ptb)});
        }
        ptb_seen_ = ptb;
        for (usize i = 0; i < drop_counters.size(); ++i) {
            report_drop(drop_counters.at(i).name, sum(rt_, drop_counters.at(i).field),
                        drops_seen_.at(i), drops_logged_.at(i));
        }
        for (usize i = 0; i < rx_drop_names.size(); ++i) {
            report_drop(rx_drop_names.at(i), sum_rx_drop(rt_, i), rx_drops_seen_.at(i),
                        rx_drops_logged_.at(i));
        }
    }

public:
    // Decision 0028: what each worker's UDP socket lost in the kernel since
    // the last poll, from one getsockopt per socket (os::socket_drops) and
    // never from the data path. A rise is a warning every period it
    // happens, not capped like the drops the workers count: these are the
    // only sign of them, and they rise only while a worker falls behind.
    // run_control also calls this once after the loop, so the summary
    // counts the last period.
    void poll_socket_drops() noexcept
    {
        for (u32 i = 0; i < rt_.workers; ++i) {
            SocketDropPoll& p = socket_polls_.at(i);
            if (p.failed) {
                continue;
            }
            WorkerSlot& w = rt_.worker(i);
            auto const raw = os::socket_drops(w.udp.get());
            if (!raw) {
                p.failed = true; // logged once; the other counters still run
                log_error("socket drops", raw.error());
                continue;
            }
            u32 const added = *raw - p.last; // the kernel's 32 bits wrap
            p.last = *raw;
            if (added == 0) {
                continue;
            }
            w.socket_drops.total.add(added);
            log_event("warning", {"what=udp_socket_drops worker=", Num(i), " new=", Num(added),
                                  " n=", Num(w.socket_drops.total.get())});
        }
    }

    // Feature 4 §8.3: the TUN device's own drop counters, since startup.
    void poll_tun_drops() noexcept
    {
        auto const l = read_link();
        if (!l) {
            return;
        }
        u64 const rx = l->rx_dropped - link_base_.rx_dropped;
        u64 const tx = l->tx_dropped - link_base_.tx_dropped;
        if (rx != rt_.tun_rx_dropped || tx != rt_.tun_tx_dropped) {
            rt_.tun_rx_dropped = rx;
            rt_.tun_tx_dropped = tx;
            log_event("warning", {"what=tun_drops rx_dropped=", Num(rx), " tx_dropped=", Num(tx)});
        }
    }

    // A6: the TUN's qdisc and txqueuelen, logged once; the drop baseline.
    void start_tun_stats() noexcept
    {
        auto fd = os::open_rtnl();
        tun_ifindex_ = os::interface_index(rt_.interface_name);
        if (!fd || tun_ifindex_ == 0) {
            log({"tun-stats: off (no rtnetlink socket or interface)"});
            return;
        }
        rtnl_ = std::move(*fd);
        auto const l = read_link();
        if (!l) {
            return;
        }
        link_base_ = *l;
        // NOLINTNEXTLINE(*-reinterpret-cast): the qdisc name's bytes as text
        std::string_view qdisc(reinterpret_cast<char const*>(l->qdisc.data()), l->qdisc.size());
        qdisc = qdisc.substr(0, qdisc.find('\0'));
        log({"tun: txqueuelen=", Num(l->txqlen), " qdisc=", qdisc.empty() ? "none" : qdisc});
    }

private:
    // One RTM_GETLINK; a failure turns the stats off, logged once.
    std::optional<proto::LinkInfo> read_link() noexcept
    {
        if (!rtnl_.valid()) {
            return std::nullopt;
        }
        auto const reply = os::get_link(rtnl_.get(), tun_ifindex_, link_buf_);
        auto const l = reply ? proto::parse_link_reply(*reply) : std::nullopt;
        if (!l) {
            log({"tun-stats: off (", reply ? "bad reply" : reply.error().call, ")"});
            rtnl_ = os::Fd{};
        }
        return l;
    }

    // Feature 6 §1, decision 0067: HIGH for the peer's endpoint, from the FIB
    // route's MTU metric or else its device's MTU; the TUN MTU if unknown.
    [[nodiscard]] u32 high_of(PeerId peer) noexcept
    {
        sockaddr_in6 const to = rt_.peers->endpoint(peer).load();
        if (to.sin6_family == 0 || !rtnl_.valid()) {
            return rt_.mtu;
        }
        auto const reply = os::get_route(rtnl_.get(), to.sin6_addr, rt_.fwmark, route_buf_);
        auto const r = reply ? proto::parse_route_reply(*reply) : std::nullopt;
        if (!r) {
            return rt_.mtu;
        }
        u32 link = r->mtu;
        if (link == 0 && r->oif != 0) {
            auto const lr = os::get_link(rtnl_.get(), r->oif, link_buf_);
            auto const l = lr ? proto::parse_link_reply(*lr) : std::nullopt;
            link = l ? l->mtu : 0;
        }
        u32 const overhead = (IN6_IS_ADDR_V4MAPPED(&to.sin6_addr) ? outer_v4 : outer_v6) +
                             static_cast<u32>(proto::data_min_size);
        if (link <= overhead + min_high) {
            return link == 0 ? rt_.mtu : min_high;
        }
        return std::min(rt_.mtu, link - overhead);
    }

    // §6: HIGH into the path driver; a change of HIGH, or `moved` (the
    // endpoint changed), restarts probing.
    void refresh_path(PeerId peer, MonoTime now, bool moved = false) noexcept
    {
        auto const high = static_cast<u16>(high_of(peer));
        u16& last = high_.at(static_cast<usize>(peer));
        if (last == 0) {
            path_.configure(peer, rt_.peers->immutable(peer).path_mtu, high, now);
        } else if (high != last || moved) {
            path_.restart(peer, high, now);
        }
        last = high;
    }

    // Feature 6 §6: every configured peer's path, at startup.
    void start_paths(MonoTime now) noexcept
    {
#if STYX_FAULT_POINTS
        if (pmtu_raise_s != 0) {
            path_.set_raise_every(i64{pmtu_raise_s} * ns_per_s);
        }
#endif
        for (usize i = 0; i < rt_.configured_peers; ++i) {
            refresh_path(PeerId{static_cast<u32>(i)}, now);
        }
    }

    // A resume (the wheel saw the clock jump): Feature 3 §8.1, and Feature 6
    // §6 restarts every path.
    static void on_jump(void* ctx, rt::TimeJump /*jump*/) noexcept
    {
        auto& self = *static_cast<Control*>(ctx);
        MonoTime const now = self.wheel_.now(); // advance() set it first
        log_event("time-jump");
        self.liveness_.restart();
        self.lifecycle_.fan_out(false, now);
        self.restart_paths(now);
    }

    // Feature 3 §8.1 PathChanged; only a testhook raises it until Feature 7.
    void on_path_change(MonoTime now) noexcept
    {
        lifecycle_.fan_out(true, now);
        restart_paths(now);
    }

    void restart_paths(MonoTime now) noexcept
    {
        for (usize i = 0; i < slots_.size(); ++i) {
            if (slots_[i] == SlotState::present) {
                refresh_path(PeerId{static_cast<u32>(i)}, now, true);
            }
        }
    }

    // Once a second, a few peers in turn: catches link MTU changes.
    void refresh_paths(MonoTime now) noexcept
    {
        for (usize k = 0; k < std::min<usize>(paths_per_second, slots_.size()); ++k) {
            path_next_ = (path_next_ + 1) % slots_.size();
            if (slots_[path_next_] == SlotState::present) {
                refresh_path(PeerId{static_cast<u32>(path_next_)}, now);
            }
        }
    }

    // §6.3: each worker's data packets in the last second, for owner choice.
    void sample_traffic() noexcept
    {
        for (u32 w = 0; w < rt_.workers; ++w) {
            WorkerCounters const& c = rt_.worker(w).counters;
            u64 const total = c.rx_data.get() + c.tx_data.get();
            traffic_.at(w) = total - traffic_seen_.at(w);
            traffic_seen_.at(w) = total;
        }
    }

    void reclaim_slots() noexcept
    {
        for (usize i = 0; i < slots_.size() && draining_ > 0; ++i) {
            if (slots_[i] == SlotState::draining &&
                reclaim_[i].done.load(std::memory_order_acquire)) {
                slots_[i] = SlotState::free;
                --draining_;
            }
        }
    }

    // A free slot of the least busy worker, trying busier ones if it has none.
    [[nodiscard]] std::optional<PeerId> free_slot() const noexcept
    {
        std::vector<bool> tried(rt_.workers, false); // control thread: allocation allowed
        for (u32 n = 0; n < rt_.workers; ++n) {
            u32 best = rt_.workers;
            for (u32 w = 0; w < rt_.workers; ++w) {
                if (!tried.at(w) && (best == rt_.workers || traffic_.at(w) < traffic_.at(best))) {
                    best = w;
                }
            }
            tried.at(best) = true;
            for (usize i = best; i < slots_.size(); i += rt_.workers) {
                if (slots_[i] == SlotState::free) {
                    return PeerId{static_cast<u32>(i)};
                }
            }
        }
        return std::nullopt;
    }

    void queue_request(PeerId peer, RequestKind kind) noexcept
    {
        rt_.peers->control(peer).queued.fetch_or(request_bit(kind), std::memory_order_acq_rel);
        request(HandshakeRequest{.kind = kind, .peer = static_cast<u32>(peer), .epoch = 0});
    }

    static void on_grace(rcu_head* h) noexcept
    {
        // NOLINTNEXTLINE(*-reinterpret-cast): the head is the first member (standard layout)
        reinterpret_cast<Reclaim*>(h)->done.store(true, std::memory_order_release);
    }

#if STYX_FAULT_POINTS
    // Testhooks (--test-send-hello S): every S seconds, a Feature 6 §5 hello
    // to each peer with a session, as data plaintext (check C6).
    void send_hellos(MonoTime now) noexcept
    {
        if (hello_every_s == 0 || ++hello_ticks_ % hello_every_s != 0) {
            return;
        }
        for (usize i = 0; i < slots_.size(); ++i) {
            PeerId const p{static_cast<u32>(i)};
            if (slots_[i] != SlotState::present) {
                continue;
            }
            sockaddr_in6 const to = rt_.peers->endpoint(p).load();
            if (to.sin6_family == 0) {
                continue;
            }
            usize const n = proto::write_ctl(
                std::span(hello_).subspan(proto::data_header_size),
                {.kind = proto::CtlKind::hello, .size = 16, .token = ++hellos_tx_});
            session::TxPacket pkt{
                .buffer = std::span(hello_), .inner_len = static_cast<u32>(n), .wire_len = 0};
            {
                session::RcuReadLock const lock;
                auto const b = rt_.sessions->reserve(p, 1, now);
                if (b.keypair == nullptr) {
                    continue;
                }
                seal_block(b, std::span(&pkt, 1), rt_.mtu);
            }
            u32 const owner = rt_.peers->immutable(p).owner;
            bool const ok = os::send_one(rt_.worker(owner).udp.get(),
                                         std::span(hello_).first(pkt.wire_len), to);
            log_event("test-hello-tx", {"peer=", Num(static_cast<u32>(i)), ok ? "" : " failed"});
        }
    }

    // Testhooks (--test-churn-every S): every S seconds, the last configured
    // peer is removed, or added back from its saved configuration.
    void churn(MonoTime now) noexcept
    {
        if (churn_every_s == 0 || !rt_.churn_peer || ++churn_ticks_ % churn_every_s != 0 ||
            (churn_count != 0 && churn_done_ >= churn_count)) {
            return;
        }
        ++churn_done_;
        PeerConfig const& pc = *rt_.churn_peer;
        for (usize i = 0; i < slots_.size(); ++i) {
            PeerId const p{static_cast<u32>(i)};
            if (slots_[i] == SlotState::present &&
                rt_.peers->immutable(p).public_key == pc.public_key) {
                (void)remove_peer(p, now);
                return;
            }
        }
        if (!add_peer(pc, now)) {
            log_event("peer-add-failed", {"reason=no free slot"});
        }
    }
#endif

    static void report_drop(std::string_view name, u64 now_total, u64& seen, u64& logged) noexcept
    {
        if (now_total > seen && logged < logged_per_kind) {
            ++logged;
            log_event("drop", {"what=", name, " n=", Num(now_total)});
        }
        seen = now_total;
    }

    Runtime& rt_;
    os::SignalFd const& signals_;
    os::TimerFd timer_;
    os::Epoll epoll_;
    rt::TimerWheel wheel_;
    rt::Timer stats_;
    LifecycleDriver lifecycle_;
    PathDriver path_;
    std::vector<u8> ctl_buf_; // one §5 message, up to a probe of the TUN MTU
    std::vector<u16> high_;   // per slot: the HIGH last given to path_; 0: not yet
    std::array<u8, session::SessionTable::tx_buffer_size(0)> keepalive_{};
    u64 keepalives_tx_ = 0;
    u64 keepalives_rx_ = 0;
    u64 keepalive_rx_logged_ = 0;
    u64 ptb_seen_ = 0;
    u64 ptb_logged_ = 0;
    u64 cookie_replies_ = 0;
    u64 handshake_drops_ = 0;
    std::array<u64, drop_counters.size()> drops_seen_{};
    std::array<u64, drop_counters.size()> drops_logged_{};
    std::array<u64, rx_drop_names.size()> rx_drops_seen_{};
    std::array<u64, rx_drop_names.size()> rx_drops_logged_{};
    // Per worker: the kernel's last drop count read, and whether reading it
    // failed (then it is not read again).
    struct SocketDropPoll {
        u32 last = 0; // a new socket starts at 0
        bool failed = false;
    };
    std::vector<SocketDropPoll> socket_polls_;
    os::Fd rtnl_; // §8.3; closed when a read fails
    u32 tun_ifindex_ = 0;
    proto::LinkInfo link_base_;
    std::array<u8, 16384> link_buf_{}; // one RTM_NEWLINK reply
    std::array<u8, 1024> route_buf_{}; // one RTM_NEWROUTE reply
    usize path_next_ = 0;

    LivenessMonitor liveness_;
    std::vector<ThreadSample> samples_; // the handshake thread, then workers 0, 1, ...
    std::string_view notify_socket_;    // $NOTIFY_SOCKET; empty without systemd
    bool watchdog_failed_ = false;

    // §6.3: per slot, control's view; a removed slot drains for a grace period.
    enum class SlotState : u8 { free, present, draining };
    struct Reclaim {
        rcu_head head{}; // first: on_grace recovers the Reclaim from it
        std::atomic<bool> done{false};
    };
    static_assert(std::is_standard_layout_v<Reclaim>);
    std::vector<SlotState> slots_;
    std::unique_ptr<Reclaim[]> reclaim_; // NOLINT(*-avoid-c-arrays): one per slot, never moved
    usize draining_ = 0;
    std::vector<u64> traffic_;      // per worker, data packets in the last second
    std::vector<u64> traffic_seen_; // per worker, the totals at the last sample
#if STYX_FAULT_POINTS
    u64 churn_ticks_ = 0;
    u32 churn_done_ = 0;
    u64 hello_ticks_ = 0;
    u64 hellos_tx_ = 0;
    std::array<u8, session::SessionTable::tx_buffer_size(16)> hello_{};
#endif
};

void ControlDeleter::operator()(Control* c) const noexcept
{
    delete c; // NOLINT(cppcoreguidelines-owning-memory): the unique_ptr's deleter
}

ControlPtr make_control(Runtime& rt, os::SignalFd const& signals) noexcept
{
    auto timer = os::TimerFd::create();
    auto epoll = os::Epoll::create();
    if (!timer || !epoll) {
        log_error("control", !timer ? timer.error() : epoll.error());
        return nullptr;
    }
    ControlPtr control(new Control(rt, signals, std::move(*timer),
                                   std::move(*epoll), // NOLINT(*-owning-memory)
                                   rt::clock_now()));
    if (!control->add_sources()) {
        log({"control: epoll_ctl failed"});
        return nullptr;
    }
    control->start_tun_stats();
    return control;
}

int run_control(Runtime& rt, Control& control) noexcept
{
    int const code = control.loop();
    control.poll_socket_drops(); // so the summary includes the last period
    control.poll_tun_drops();
    // Feature 3 §6.3, §11.2: the netns tests require zero corrections.
    LifecycleDriver const& d = control.lifecycle();
    control.log_paths();
    log_event("lifecycle-summary", {"lifecycle_sweep_corrections=", Num(d.sweep_corrections()),
                                    " keepalives_sent=", Num(d.keepalives_sent()), " stale_result=",
                                    Num(d.counter(lifecycle::CounterId::stale_result))});
    rt.stopping.store(true, std::memory_order_release);
    rt.ring_workers();
    rt.handshake_bell->ring();
    return code;
}

void log_summary(Runtime const& rt) noexcept
{
    // One line per worker, then the totals; counts only.
    for (auto const& w : rt.worker_slots) {
        WorkerCounters const& c = w->counters;
        log_event("worker-summary", {"worker=",
                                     Num(w->id),
                                     " rx_data=",
                                     Num(c.rx_data.get()),
                                     " rx_keepalive=",
                                     Num(c.rx_keepalive.get()),
                                     " tx_data=",
                                     Num(c.tx_data.get()),
                                     " handshake_jobs=",
                                     Num(c.handshake_jobs.get()),
                                     " misrouted=",
                                     Num(c.misrouted.get()),
                                     " staged=",
                                     Num(c.staged.get()),
                                     " send_blocked=",
                                     Num(c.send_blocked.get()),
                                     " wakeups=",
                                     Num(w->heartbeat.beats.get()),
                                     " socket_drops=",
                                     Num(w->socket_drops.total.get()),
                                     " tx_superpackets=",
                                     Num(c.tx_superpackets.get()),
                                     " tx_segments=",
                                     Num(c.tx_segments.get()),
                                     " tx_gso_messages=",
                                     Num(c.tx_gso_messages.get()),
                                     " tx_gso_fallbacks=",
                                     Num(c.tx_gso_fallbacks.get()),
                                     " tx_gso_mtu_splits=",
                                     Num(c.tx_gso_mtu_splits.get()),
                                     " vnet_bad=",
                                     Num(c.vnet_bad.get()),
                                     " inner_bad=",
                                     Num(c.inner_bad.get()),
                                     " rx_gro_messages=",
                                     Num(c.rx_gro_messages.get()),
                                     " rx_gro_segments=",
                                     Num(c.rx_gro_segments.get()),
                                     " tun_writes=",
                                     Num(c.tun_writes.get()),
                                     " tun_coalesced=",
                                     Num(c.tun_coalesced.get()),
                                     " pool_large_exhausted=",
                                     Num(c.pool_large_exhausted.get())});
        // Feature 5 §9, on its own line: the line above is at the log's length limit.
        log_event("pipeline-summary", {"worker=",
                                       Num(w->id),
                                       " jobs_inline=",
                                       Num(c.jobs_inline.get()),
                                       " jobs_offloaded=",
                                       Num(c.jobs_offloaded.get()),
                                       " jobs_stolen=",
                                       Num(c.jobs_stolen.get()),
                                       " steal_attempts_empty=",
                                       Num(c.steal_attempts_empty.get()),
                                       " inflight_full=",
                                       Num(c.inflight_full.get()),
                                       " inflight_peer_full=",
                                       Num(c.inflight_peer_full.get()),
                                       " tx_inflight_peer_full=",
                                       Num(c.tx_inflight_peer_full.get()),
                                       " doorbells_rung=",
                                       Num(c.doorbells_rung.get()),
                                       " tx_jobs_inline=",
                                       Num(c.tx_jobs_inline.get()),
                                       " tx_jobs_offloaded=",
                                       Num(c.tx_jobs_offloaded.get()),
                                       " nonce_block_limit_stage=",
                                       Num(c.nonce_block_limit_stage.get()),
                                       " push_passes=",
                                       Num(c.push_passes.get()),
                                       " stuck_takebacks=",
                                       Num(c.stuck_takebacks.get())});
        log_event("mtu-summary",
                  {"worker=", Num(w->id), " tx_recut_tcp=", Num(c.tx_recut_tcp.get()),
                   " ptb_sent=", Num(c.ptb_sent.get()), " ptb_limited=", Num(c.ptb_limited.get()),
                   " tx_over_mtu_dropped=", Num(c.tx_over_mtu_dropped.get()),
                   " tx_over_mtu_fragmented=", Num(c.tx_over_mtu_fragmented.get()),
                   " ctl_rx_bad=", Num(c.ctl_rx_bad.get())});
    }
    log_event("summary",
              {"rx_data=", Num(sum(rt, &WorkerCounters::rx_data)),
               " tx_data=", Num(sum(rt, &WorkerCounters::tx_data)),
               " misrouted=", Num(sum(rt, &WorkerCounters::misrouted)),
               " queue_full_drop=", Num(sum(rt, &WorkerCounters::staged_dropped)),
               " handshake_ring_full=", Num(sum(rt, &WorkerCounters::handshake_ring_full)),
               " socket_drops=", Num(socket_drops_total(rt)), " tun_rx_dropped=",
               Num(rt.tun_rx_dropped), " tun_tx_dropped=", Num(rt.tun_tx_dropped)});
}

} // namespace styx::engine
