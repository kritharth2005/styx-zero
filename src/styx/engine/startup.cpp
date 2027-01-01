#include "styx/engine/startup.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/engine/config.hpp"
#include "styx/engine/handshake_thread.hpp"
#include "styx/engine/inject.hpp" // IWYU pragma: keep (empty unless STYX_FAULT_POINTS)
#include "styx/engine/log.hpp"
#include "styx/engine/peers.hpp"
#include "styx/engine/reconcile.hpp"
#include "styx/engine/runtime.hpp"
#include "styx/engine/rx_pipeline.hpp"
#include "styx/engine/shared.hpp"
#include "styx/engine/tx_pipeline.hpp"
#include "styx/engine/worker.hpp"
#include "styx/engine/ws_deque.hpp"
#include "styx/os/clock.hpp"
#include "styx/os/epoll.hpp"
#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"
#include "styx/os/reuseport_bpf.hpp"
#include "styx/os/thread.hpp"
#include "styx/os/tun.hpp"
#include "styx/os/udp.hpp"
#include "styx/rt/clock.hpp"
#include "styx/rt/doorbell.hpp"
#include "styx/rt/mpsc_ring.hpp"
#include "styx/rt/spsc_ring.hpp"
#include "styx/session/handshake.hpp"
#include "styx/session/index_table.hpp"
#include "styx/session/noise.hpp"
#include "styx/session/random.hpp"
#include "styx/session/sessions.hpp"

#include <sys/epoll.h>
#include <sys/types.h>
#include <time.h> // NOLINT(modernize-deprecated-headers): nanosleep is POSIX
#include <urcu/urcu-memb.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdlib>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace styx::engine {
namespace {

constexpr i64 latch_deadline_ns = 5 * ns_per_s;
constexpr i64 stop_deadline_ns = ns_per_s; // §8.2

// §3.3: a peer's indices must steer its data to its owner worker.
bool owner_accepts(void const* ctx, PeerId peer, u32 index) noexcept
{
    auto const& peers = *static_cast<PeerTable const*>(ctx);
    u32 const w = peers.workers();
    return PeerTable::steers_to(index, PeerTable::owner_of(peer, w), w);
}

// The value of a create() result on the heap, or null if it failed.
template <typename Result>
auto boxed(Result r) noexcept
{
    using T = std::remove_cvref_t<decltype(*r)>;
    if (!r.has_value()) {
        return std::unique_ptr<T>{};
    }
    return std::make_unique<T>(std::move(*r));
}

void fail(std::string_view step, std::string_view what) noexcept
{
    log({step, ": ", what});
}

// One TUN queue; with offloads, the vnet header and the offloads the
// kernel accepts (refused ones are off, not fatal).
std::optional<os::Fd> open_tun(Runtime& rt, EngineConfig const& cfg) noexcept
{
    auto fd = os::open_tun_queue(cfg.interface_name, true, cfg.offload);
    if (!fd) {
        log_error("tun", fd.error());
        return std::nullopt;
    }
    if (!cfg.offload) {
        return std::move(*fd);
    }
    if (auto r = os::set_tun_vnet_header(fd->get()); !r) {
        log_error("tun", r.error());
        return std::nullopt;
    }
    auto const flags = os::set_tun_offloads(fd->get(), true);
    if (!flags) {
        log_error("tun", flags.error());
        return std::nullopt;
    }
    rt.io.tun_offloads = *flags;
    return std::move(*fd);
}

// Feature 4 §2.2: GSO on send and GRO on receive, each on only when every
// worker socket takes it.
void probe_udp_offloads(Runtime& rt, EngineConfig const& cfg, int fd, bool first) noexcept
{
    bool const gso = cfg.offload && os::udp_gso_supported(fd);
    rt.io.udp_gso = first ? gso : rt.io.udp_gso && gso;
    bool const gro = cfg.offload && os::set_udp_gro(fd, true);
    rt.io.udp_gro = first ? gro : rt.io.udp_gro && gro;
}

// §2.2: GRO on every socket or none (a GRO batch needs 64 KiB buffers).
void settle_udp_gro(Runtime const& rt, EngineConfig const& cfg) noexcept
{
    if (cfg.offload && !rt.io.udp_gro) {
        for (auto const& w : rt.worker_slots) {
            (void)os::set_udp_gro(w->udp.get(), false);
        }
    }
}

bool open_io(Runtime& rt, EngineConfig const& cfg) noexcept
{
    // TUN queues, one per worker (§3.4, K3), then the MTU and link.
    std::vector<os::Fd> tun;
    for (u32 i = 0; i < rt.workers; ++i) {
        auto fd = open_tun(rt, cfg);
        if (!fd) {
            return false;
        }
        tun.push_back(std::move(*fd));
    }
    rt.io.vnet_hdr = cfg.offload;
    if (auto r = os::set_mtu_and_up(cfg.interface_name, cfg.mtu); !r) {
        log_error("tun", r.error());
        return false;
    }
    // UDP sockets bound in worker order (§3.1), then the steering program
    // on member 0 (§3.2).
    for (u32 i = 0; i < rt.workers; ++i) {
        auto udp = os::open_udp_reuseport(
            os::UdpOptions{.port = cfg.listen_port,
                           .recv_buffer = static_cast<int>(cfg.socket_recv_buffer),
                           .send_buffer = static_cast<int>(cfg.socket_send_buffer),
                           .fwmark = cfg.fwmark});
        if (!udp) {
            log_error("udp", udp.error());
            return false;
        }
        if (auto const b = os::socket_buffers(udp->get())) {
            rt.io.socket_buffers = *b; // the same for every socket
        }
        probe_udp_offloads(rt, cfg, udp->get(), i == 0);
        auto bell = rt::Doorbell::create();
        auto events = rt::SpscRing<WorkerEvent>::create(worker_event_ring_capacity);
        if (!bell || !events) {
            fail("allocate", "worker doorbell or event ring");
            return false;
        }
        auto deque = WsDeque<u32>::create(rx_slots);
        auto tx_deque = WsDeque<u32>::create(tx_slots);
        if (!deque || !tx_deque) {
            fail("allocate", "worker job deque");
            return false;
        }
        rt.worker_slots.push_back(std::make_unique<WorkerSlot>(
            i, std::move(*udp), std::move(tun[i]), std::move(*bell), std::move(*events)));
        rt.worker_slots.back()->rx.deque = std::move(deque);
        rt.worker_slots.back()->tx.deque = std::move(tx_deque);
    }
    settle_udp_gro(rt, cfg);
    // §2.3: one line with what the kernel accepted (the same for every
    // worker: offloads are per device, GSO per kernel).
    log({"io: vnet_hdr=", Num(rt.io.vnet_hdr ? 1 : 0), " tun_offloads=", Num(rt.io.tun_offloads),
         " udp_gso=", Num(rt.io.udp_gso ? 1 : 0), " udp_gro=", Num(rt.io.udp_gro ? 1 : 0),
         " workers=", Num(rt.workers), " rcvbuf=", Num(rt.io.socket_buffers.recv), "/",
         Num(cfg.socket_recv_buffer), " sndbuf=", Num(rt.io.socket_buffers.send), "/",
         Num(cfg.socket_send_buffer)});
    auto const program = os::steering_program(rt.workers);
    if (auto r = os::attach_reuseport_cbpf(rt.worker(0).udp.get(), program); !r) {
        log_error("steering", r.error());
        return false;
    }
    return true;
}

} // namespace

std::unique_ptr<Runtime> build_runtime(EngineConfig& cfg, session::RandomSource& rng) noexcept
{
    auto rt = std::make_unique<Runtime>();
    rt->interface_name = cfg.interface_name;
    rt->workers = cfg.workers;
    rt->mtu = cfg.mtu;
    rt->fwmark = cfg.fwmark;
    rt->pool_small = cfg.pool_small;
    rt->pool_large = cfg.pool_large;
    rt->rng = &rng;

    // Step 6: allocation.
    usize const max_peers = cfg.max_peers;
    rt->peers = std::make_unique<PeerTable>(max_peers, cfg.workers);
    rt->peers->clear_activity(rt::clock_now());
    rt->indices =
        std::make_unique<session::IndexTable>(index_table_live_for(max_peers, cfg.workers), rng);
    auto sessions = session::SessionTable::create({.max_peers = max_peers}, *rt->indices);
    if (!sessions) {
        std::array<char, 512> msg{};
        usize const n = sessions.error().describe(msg);
        fail("allocate", std::string_view(msg.data(), n));
        return nullptr;
    }
    rt->sessions = std::move(*sessions);
    rt->index_policy = session::IndexPolicy{.accepts = &owner_accepts, .ctx = rt->peers.get()};
    rt->gate.peers = rt->peers.get();
    rt->gate.initiated_epoch.assign(max_peers, 0);
    auto hs = session::HandshakeEngine::create(
        session::StaticIdentity::from_private(cfg.private_key.bytes()),
        session::HandshakeConfig{
            .rate_limit = {},
            .index_policy = rt->index_policy,
            .install_gate = {.allows = &InstallGateState::allows, .ctx = &rt->gate}},
        rng, *rt->indices, *rt->sessions);
    if (!hs) {
        std::array<char, 512> msg{};
        usize const n = hs.error().describe(msg);
        fail("allocate", std::string_view(msg.data(), n));
        return nullptr;
    }
    rt->handshake = boxed(std::move(hs));
    // Feature 5 §6.3: the same steps as a run-time add, without the handshake thread.
    MonoTime const now = rt::clock_now();
    for (usize i = 0; i < cfg.peers.size(); ++i) {
        PeerConfig const& pc = cfg.peers[i];
        PeerId const id{static_cast<u32>(i)};
        if (!configure_slot(*rt, id, pc, now)) {
            fail("allocate", "allowed IPs");
            return nullptr;
        }
        if (auto const r = rt->handshake->add_staged(id); !r) {
            fail("config", r.error() == session::HandshakeError::key_in_use
                               ? "two peers have the same public key"
                               : "a peer's public key is a low-order point");
            return nullptr;
        }
    }
#if STYX_FAULT_POINTS
    if (churn_every_s > 0 && !cfg.peers.empty()) {
        PeerConfig const& live = cfg.peers.back(); // the netns tests' live peer
        PeerConfig& c = rt->churn_peer.emplace();
        c.public_key = live.public_key;
        std::ranges::copy(live.psk.bytes(), c.psk.mutable_bytes().begin());
        c.allowed_ips = live.allowed_ips;
        c.endpoint = live.endpoint;
        c.persistent_keepalive_s = live.persistent_keepalive_s;
        c.intent = live.intent;
        c.probe_after_s = live.probe_after_s;
        c.roam = live.roam;
    }
#endif
    rt->configured_peers = cfg.peers.size();
    rt->handshake_jobs = boxed(rt::MpscRing<HandshakeJob>::create(handshake_ring_capacity));
    rt->handshake_results = boxed(rt::SpscRing<HandshakeResult>::create(result_ring_capacity));
    rt->requests = boxed(rt::SpscRing<HandshakeRequest>::create(request_kinds * max_peers));
    rt->handshake_bell = boxed(rt::Doorbell::create());
    rt->control_bell = boxed(rt::Doorbell::create());
    if (!rt->handshake_jobs || !rt->handshake_results || !rt->requests || !rt->handshake_bell ||
        !rt->control_bell) {
        fail("allocate", "rings or doorbells");
        return nullptr;
    }

    // Step 7: I/O.
    if (!open_io(*rt, cfg)) {
        return nullptr;
    }
    return rt;
}

namespace {

// Runs a thread's function, then reports its end to control (§8.2's join
// deadline waits for these).
template <typename F>
std::expected<os::Thread, os::Error> start_thread(Runtime& rt, Heartbeat& hb, F f) noexcept
{
    return os::Thread::start([&rt, &hb, f] {
        f();
        hb.exited.store(true, std::memory_order_release);
        rt.control_bell->ring();
    });
}

} // namespace

bool start_threads(Runtime& rt, std::vector<os::Thread>& threads) noexcept
{
    // call_rcu from the handshake thread (keypair retirement) would create
    // liburcu's default call_rcu thread, allocating, on first use: create
    // it now (decision 0024).
    (void)urcu_memb_get_default_call_rcu_data();

    auto epoll = os::Epoll::create();
    if (!epoll || !epoll->add(rt.control_bell->fd(), EPOLLIN, 0)) {
        fail("threads", "epoll for the startup latch");
        return false;
    }
    threads.reserve(1 + rt.workers);
    auto hs = start_thread(rt, rt.handshake_heartbeat, [&rt] { run_handshake_thread(rt); });
    if (!hs) {
        log_error("threads", hs.error());
        return false;
    }
    threads.push_back(std::move(*hs));
    for (u32 i = 0; i < rt.workers; ++i) {
        auto w = start_thread(rt, rt.worker(i).heartbeat, [&rt, i] { run_worker(rt, i); });
        if (!w) {
            log_error("threads", w.error());
            return false;
        }
        threads.push_back(std::move(*w));
    }
    u32 const expected = 1 + rt.workers;
    MonoTime const deadline{os::boottime_now().ns + latch_deadline_ns};
    std::array<epoll_event, 1> ev{};
    while (rt.ready_threads.load(std::memory_order_acquire) < expected) {
        i64 const left = deadline.ns - os::boottime_now().ns;
        if (left <= 0) {
            // §8.1 step 9: a thread that does not start in 5 s is a fault.
            log({"threads: not ready within 5 s"});
            std::abort();
        }
        constexpr i64 ns_per_ms = 1'000'000;
        [[maybe_unused]] auto const woke =
            epoll->wait(ev, static_cast<int>((left / ns_per_ms) + 1));
        (void)rt.control_bell->drain();
    }
    if (rt.start_failed.load(std::memory_order_acquire)) {
        fail("threads", "a thread failed to start (thread name, pool or epoll)");
        return false;
    }
    return true;
}

void stop_threads(Runtime& rt, std::vector<os::Thread>& threads) noexcept
{
    rt.stopping.store(true, std::memory_order_release);
    rt.ring_workers();
    rt.handshake_bell->ring();
    // §8.2: every thread that started must end within 1 s. The threads
    // started are the handshake thread and then workers 0, 1, ... in order.
    auto const exited = [&rt, n = threads.size()](usize i) {
        Heartbeat const& hb =
            i == 0 ? rt.handshake_heartbeat : rt.worker(static_cast<u32>(i - 1)).heartbeat;
        return i >= n || hb.exited.load(std::memory_order_acquire);
    };
    MonoTime const deadline{os::boottime_now().ns + stop_deadline_ns};
    for (usize i = 0; i < threads.size(); ++i) {
        while (!exited(i)) {
            if (os::boottime_now().ns >= deadline.ns) {
                if (i == 0) {
                    log({"stop: styx-hs did not stop within 1 s"});
                } else {
                    log({"stop: styx-w", Num(i - 1), " did not stop within 1 s"});
                }
                std::abort();
            }
            // The exiting thread rings control's doorbell; a short sleep
            // bounds the wait if the ring is missed.
            constexpr timespec poll{.tv_sec = 0, .tv_nsec = 1'000'000};
            (void)::nanosleep(&poll, nullptr);
        }
    }
    for (auto& t : threads) {
        t.join();
    }
    threads.clear();
}

bool check_tun_not_held(Runtime const& rt) noexcept
{
    std::array<pid_t, 4> holders{};
    usize const n = os::tun_holders(rt.interface_name, holders);
    if (n == 0) {
        return true;
    }
    log({"reconcile: another process holds ", rt.interface_name, " (pid ",
         Num(static_cast<u64>(holders[0])), ")"});
    return false;
}

bool reconcile(Runtime const& rt) noexcept
{
    // In order; each step is logged before it runs, and the first failure
    // stops the list.
    return std::ranges::all_of(reconcile_steps, [&rt](ReconcileStep const& step) {
        log({"reconcile: ", step.name});
        return step.run(rt);
    });
}

} // namespace styx::engine
