#include "styx/engine/handshake_thread.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/engine/inject.hpp"
#include "styx/engine/runtime.hpp"
#include "styx/engine/shared.hpp"
#include "styx/os/clock.hpp"
#include "styx/os/epoll.hpp"
#include "styx/os/thread.hpp"
#include "styx/os/udp.hpp"
#include "styx/proto/constants.hpp"
#include "styx/proto/messages.hpp"
#include "styx/rt/clock.hpp"
#include "styx/rt/push_result.hpp"
#include "styx/session/cookie.hpp"
#include "styx/session/handshake.hpp"
#include "styx/session/rcu.hpp"

#include <netinet/in.h>
#include <sys/epoll.h>

#include <array>
#include <atomic>
#include <cstring>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace styx::engine {
namespace {

using session::Outcome;

// Jobs taken per pop. A full pop means the ring held at least this many:
// the §2 "under load" depth.
constexpr usize pop_size = under_load_depth;

// IPv4 sources reach the dual-stack sockets as IPv4-mapped addresses; the
// cookie MACs see them as IPv4, as WireGuard does.
[[nodiscard]] session::SourceAddress source_of(sockaddr_in6 const& a) noexcept
{
    constexpr usize v4_offset = 12; // ::ffff:a.b.c.d
    u16 const port = ntohs(a.sin6_port);
    std::array<u8, 16> ip{};
    std::memcpy(ip.data(), &a.sin6_addr, ip.size());
    if (IN6_IS_ADDR_V4MAPPED(&a.sin6_addr)) { // NOLINT(*-macro-usage,*-cast*): the libc test
        std::array<u8, 4> v4{};
        std::memcpy(v4.data(), ip.data() + v4_offset, v4.size());
        return session::SourceAddress::v4(v4, port);
    }
    return session::SourceAddress::v6(ip, port);
}

} // namespace

HandshakeServer::HandshakeServer(Runtime& r, os::Epoll epoll)
    : rt_(r)
    , epoll_(std::move(epoll))
    , jobs_(pop_size)
{
}

bool HandshakeServer::add_sources() noexcept
{
    return epoll_.add(rt_.handshake_bell->fd(), EPOLLIN, 0).has_value();
}

void HandshakeServer::loop() noexcept
{
    std::array<epoll_event, 1> ev{};
    while (!stopping()) {
        (void)rt_.handshake_bell->drain();
        bool more = serve_requests();
        more = serve_jobs() || more;
        rt_.handshake_heartbeat.beats.add();
        if (more || stopping()) {
            continue;
        }
        // Sleep only when both rings are still empty after announcing it
        // (§2 doorbells).
        bool const idle =
            rt_.handshake_jobs->empty_before_sleep() && rt_.requests->empty_before_sleep();
        if (idle) {
            auto const n = epoll_.wait(ev, -1);
            STYX_ASSERT(n.has_value());
        }
    }
}

bool HandshakeServer::stopping() const noexcept
{
    return rt_.stopping.load(std::memory_order_acquire);
}

// Control's requests (feature 3 §6.4).
bool HandshakeServer::serve_requests() noexcept
{
    bool any = false;
    HandshakeRequest req;
    while (rt_.requests->try_pop(req)) {
        any = true;
        PeerId const peer{req.peer};
        PeerControl& c = rt_.peers->control(peer);
        // Taken: control may queue another of this kind from here on.
        c.queued.fetch_and(static_cast<u8>(~request_bit(req.kind)), std::memory_order_acq_rel);
        at_handshake_step(HandshakeStep::request_taken, req.peer, req.epoch);
        switch (req.kind) {
        case RequestKind::initiate:
            initiate(peer, c);
            break;
        // Destroying is never wrong (the automaton re-reads the slots
        // at every step), so these run whatever their epoch: a Disable
        // followed at once by an enable must still retire every slot
        // (decision 0036).
        case RequestKind::zero_slots:
            rt_.sessions->retire_all(peer);
            break;
        case RequestKind::zero_pending:
            (void)rt_.handshake->cancel_pending(peer);
            break;
        case RequestKind::disable:
            (void)rt_.handshake->cancel_pending(peer);
            rt_.sessions->retire_all(peer);
            break;
        case RequestKind::add_peer:
            add_peer(peer);
            break;
        case RequestKind::remove_peer:
            rt_.handshake->remove_peer(peer);
            rt_.sessions->retire_all(peer);
            break;
        }
    }
    return any;
}

// Feature 5 §6.3: the peer control staged at this slot; control hears either way.
void HandshakeServer::add_peer(PeerId peer) noexcept
{
    bool const ok = rt_.handshake->add_staged(peer).has_value();
    report(HandshakeResult{.kind = HandshakeEvent::peer_added,
                           .needs_confirmation = false,
                           .detail = static_cast<u8>(ok ? 0 : 1),
                           .peer = static_cast<u32>(peer),
                           .epoch = 0,
                           .source = {}});
}

// The latest initiation control wants is for initiate_epoch: queued
// requests of one kind are merged, so the request's own epoch may be
// older. It is ignored unless that epoch is still the published one.
void HandshakeServer::initiate(PeerId peer, PeerControl const& c) noexcept
{
    u32 const epoch = c.initiate_epoch.load(std::memory_order_acquire);
    HandshakeResult res{.kind = HandshakeEvent::initiation_failed,
                        .needs_confirmation = false,
                        .detail = static_cast<u8>(InitiationFailure::cancelled),
                        .peer = static_cast<u32>(peer),
                        .epoch = epoch};
    if (epoch != c.epoch.load(std::memory_order_acquire) ||
        c.enabled.load(std::memory_order_acquire) == 0 || !rt_.handshake->present(peer)) {
        return; // cancelled before it was sent, or removed (§6.3): nothing to report
    }
    sockaddr_in6 const to = rt_.peers->endpoint(peer).load();
    if (to.sin6_family == 0) {
        res.detail = static_cast<u8>(InitiationFailure::no_endpoint);
        report(res);
        return;
    }
    auto const msg = rt_.handshake->create_initiation(peer, rt::clock_now(), os::realtime_now());
    if (!msg) {
        res.detail = static_cast<u8>(InitiationFailure::slab_full);
        report(res);
        return;
    }
    at_handshake_step(HandshakeStep::initiation_built, static_cast<u32>(peer), epoch);
    // Control may have disabled the peer or moved its epoch while the
    // message was built: then it is not sent (§4.6 P5), and the state it
    // left is destroyed, as ZeroPending would.
    if (epoch != c.epoch.load(std::memory_order_acquire) ||
        c.enabled.load(std::memory_order_acquire) == 0) {
        (void)rt_.handshake->cancel_pending(peer);
        return;
    }
    at_handshake_step(HandshakeStep::initiation_sent, static_cast<u32>(peer), epoch);
    rt_.gate.initiated_epoch.at(static_cast<usize>(peer)) = epoch;
    u32 const owner = rt_.peers->immutable(peer).owner;
    if (os::send_one(rt_.worker(owner).udp.get(), *msg, to)) {
        res.kind = HandshakeEvent::initiation_sent;
    } else {
        res.detail = static_cast<u8>(InitiationFailure::send_failed);
    }
    report(res);
}

// Handshake messages from the workers.
bool HandshakeServer::serve_jobs() noexcept
{
    usize const n = rt_.handshake_jobs->pop_batch(std::span(jobs_));
    MonoTime const now = rt::clock_now();
    if (n == jobs_.size()) {
        under_load_until_ = MonoTime{now.ns + ns_per_s};
    }
    bool const under_load = now.ns < under_load_until_.ns;
    for (usize i = 0; i < n && !stopping(); ++i) {
        serve(jobs_[i], under_load);
        // Initiations wait behind at most one job.
        (void)serve_requests();
    }
    return n == jobs_.size();
}

void HandshakeServer::serve(HandshakeJob const& job, bool under_load) noexcept
{
    std::span<u8 const> const d = std::span(job.bytes).first(job.length);
    auto const type = proto::classify(d);
    if (!type) {
        return;
    }
    session::SourceAddress const src = source_of(job.source);
    at_handshake_step(HandshakeStep::job_taken, no_peer, 0);
    MonoTime const now = rt::clock_now();
    int const fd = rt_.worker(job.worker).udp.get();
    Outcome o;
    switch (*type) {
    case proto::MessageType::initiation:
        o = rt_.handshake->on_initiation(d, src, under_load, now);
        break;
    case proto::MessageType::response:
        o = rt_.handshake->on_response(d, src, under_load, now);
        break;
    case proto::MessageType::cookie_reply:
        o = rt_.handshake->on_cookie_reply(d, now);
        break;
    case proto::MessageType::data:
        return; // workers never send these here
    }
    HandshakeResult res{.kind = HandshakeEvent::dropped,
                        .needs_confirmation = false,
                        .detail = static_cast<u8>(o.reason),
                        .peer = static_cast<u32>(o.peer),
                        .epoch = 0,
                        .source = job.source};
    switch (o.kind) {
    case Outcome::Kind::drop:
        switch (o.reason) {
        case session::DropReason::no_index:
        case session::DropReason::no_keypair:
            // Authenticated, then failed for want of a slot: still a
            // message heard from the peer (feature 3 HandshakeSeen).
            if (*type == proto::MessageType::response) {
                res.kind = HandshakeEvent::initiation_failed;
                res.detail = static_cast<u8>(InitiationFailure::slab_full);
                res.epoch = rt_.gate.initiated_epoch.at(static_cast<usize>(o.peer));
                report(res);
            }
            res.kind = HandshakeEvent::seen;
            break;
        case session::DropReason::refused:
            // A disabled peer, or a response to a cancelled initiation:
            // control discards both (its epoch or phase has moved on).
            if (*type == proto::MessageType::response) {
                res.kind = HandshakeEvent::initiation_failed;
                res.detail = static_cast<u8>(InitiationFailure::cancelled);
                res.epoch = rt_.gate.initiated_epoch.at(static_cast<usize>(o.peer));
            }
            break;
        default:
            break;
        }
        break;
    case Outcome::Kind::send_cookie_reply:
        (void)os::send_one(fd, o.cookie_reply, job.source);
        res.kind = HandshakeEvent::cookie_reply_sent;
        break;
    case Outcome::Kind::send_response:
        (void)os::send_one(fd, o.response, job.source);
        res.kind = HandshakeEvent::responded;
        res.epoch = rt_.peers->control(o.peer).epoch.load(std::memory_order_acquire);
        break;
    case Outcome::Kind::session_established:
        res.kind = HandshakeEvent::established;
        res.needs_confirmation = o.needs_confirmation;
        res.epoch = rt_.gate.initiated_epoch.at(static_cast<usize>(o.peer));
        // A keypair that can send: workers retry their staged packets.
        rt_.ring_workers();
        break;
    case Outcome::Kind::cookie_stored:
        res.kind = HandshakeEvent::cookie_stored;
        break;
    }
    report(res);
}

// §2: never dropped. While the ring is full the thread takes no input.
void HandshakeServer::report(HandshakeResult const& res) noexcept
{
    at_handshake_step(HandshakeStep::result_ready, res.peer, res.epoch);
    for (;;) {
        auto const r = rt_.handshake_results->try_push_notify(res);
        if (r == rt::PushResult::pushed_wake) {
            rt_.control_bell->ring();
        }
        if (r != rt::PushResult::full) {
            return;
        }
        // Control drains results at least once per wakeup; it is
        // rung so it wakes, and is given time to run.
        rt_.control_bell->ring();
        std::array<epoll_event, 1> ev{};
        [[maybe_unused]] auto const woke = epoll_.wait(ev, 1);
        if (stopping()) {
            return;
        }
    }
}

void run_handshake_thread(Runtime& r) noexcept
{
    session::RcuThread const rcu;
    std::unique_ptr<HandshakeServer> t;
    {
        bool ok = os::set_thread_name("styx-hs").has_value();
        auto epoll = os::Epoll::create();
        ok = ok && epoll.has_value();
        if (ok) {
            t = std::make_unique<HandshakeServer>(r, std::move(*epoll));
            ok = t->add_sources();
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
    t->loop();
    STYX_ASSERT(r.stopping.load(std::memory_order_acquire));
}

} // namespace styx::engine
