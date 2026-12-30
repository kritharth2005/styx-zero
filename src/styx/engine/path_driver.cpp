#include "styx/engine/path_driver.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/engine/log.hpp"
#include "styx/pmtu/automaton.hpp"
#include "styx/proto/messages.hpp"
#include "styx/rt/timer_wheel.hpp"

#include <algorithm>
#include <memory>

namespace styx::engine {

namespace pm = styx::pmtu;

PathDriver::PathDriver(usize peers, rt::TimerWheel& wheel, PathIo& io)
    : wheel_(wheel)
    , io_(io)
    , peers_(std::make_unique<Peer[]>(peers)) // NOLINT(*-avoid-c-arrays)
    , n_(peers)
{
    for (usize i = 0; i < n_; ++i) {
        peers_[i].owner = this;
        peers_[i].id = PeerId{static_cast<u32>(i)};
    }
}

PathDriver::~PathDriver()
{
    for (usize i = 0; i < n_; ++i) {
        wheel_.cancel(peers_[i].timer);
    }
}

PathDriver::Peer* PathDriver::find(PeerId peer) noexcept
{
    auto const i = static_cast<usize>(peer);
    return i < n_ ? &peers_[i] : nullptr;
}

pm::State const& PathDriver::state(PeerId peer) const noexcept
{
    auto const i = static_cast<usize>(peer);
    STYX_ASSERT(i < n_);
    return peers_[i].s;
}

PathCounters const& PathDriver::counters(PeerId peer) const noexcept
{
    auto const i = static_cast<usize>(peer);
    STYX_ASSERT(i < n_);
    return peers_[i].c;
}

void PathDriver::set_raise_every(i64 ns) noexcept
{
    for (usize i = 0; i < n_; ++i) {
        peers_[i].s.raise_every = ns;
    }
}

void PathDriver::configure(PeerId peer, bool auto_mode, u16 high, MonoTime now) noexcept
{
    if (Peer* p = find(peer)) {
        evaluate(*p,
                 pm::Input{.kind = pm::InputKind::configure,
                           .auto_mode = auto_mode,
                           .high = high,
                           .low = low_of(high)},
                 now);
    }
}

void PathDriver::connected(PeerId peer, MonoTime now) noexcept
{
    if (Peer* p = find(peer)) {
        evaluate(*p, pm::Input{.kind = pm::InputKind::connected}, now);
    }
}

void PathDriver::restart(PeerId peer, u16 high, MonoTime now) noexcept
{
    if (Peer* p = find(peer)) {
        evaluate(*p, pm::Input{.kind = pm::InputKind::restart, .high = high, .low = low_of(high)},
                 now);
    }
}

void PathDriver::disable(PeerId peer, MonoTime now) noexcept
{
    if (Peer* p = find(peer)) {
        evaluate(*p, pm::Input{.kind = pm::InputKind::disable}, now);
    }
}

void PathDriver::on_ctl(PeerId peer, proto::CtlMessage const& m, MonoTime now) noexcept
{
    Peer* p = find(peer);
    if (p == nullptr) {
        return;
    }
    if (m.kind == proto::CtlKind::ack) {
        evaluate(*p, pm::Input{.kind = pm::InputKind::ack, .size = m.size, .token = m.token}, now);
        return;
    }
    // §5: one ack per request, rate limited (GCRA).
    i64 const tat = std::max(p->ack_tat, now.ns);
    if (tat - now.ns > (ack_burst - 1) * ack_interval_ns) {
        ++p->c.acks_limited;
        return;
    }
    p->ack_tat = tat + ack_interval_ns;
    if (io_.send_ctl(peer, {.kind = proto::CtlKind::ack, .size = m.size, .token = m.token},
                     false)) {
        ++p->c.acks_sent;
    }
}

void PathDriver::evaluate(Peer& p, pm::Input in, MonoTime now) noexcept
{
    in.fresh = io_.random_token();
    pm::Observed const o = io_.observe_path(p.id, now);
    pm::StepResult const r = pm::step(p.s, in, now, o);
    for (pm::Action const& a : r.actions) {
        switch (a.kind) {
        case pm::ActionKind::send_hello:
            (void)io_.send_ctl(
                p.id, {.kind = proto::CtlKind::hello, .size = a.size, .token = a.token}, false);
            log_event("pmtu-hello-tx", {"peer=", Num(static_cast<u32>(p.id))});
            break;
        case pm::ActionKind::send_probe:
            (void)io_.send_ctl(
                p.id, {.kind = proto::CtlKind::probe, .size = a.size, .token = a.token}, true);
            break;
        case pm::ActionKind::set_mtu:
            io_.publish_path(p.id, a.size, a.flag);
            break;
        case pm::ActionKind::count:
            switch (static_cast<pm::Counter>(a.arg)) {
            case pm::Counter::probe:
                ++p.c.probes;
                break;
            case pm::Counter::loss:
                ++p.c.losses;
                break;
            case pm::Counter::blackhole:
                ++p.c.blackholes;
                break;
            }
            break;
        case pm::ActionKind::phase:
            log_event("pmtu", {"peer=", Num(static_cast<u32>(p.id)),
                               " phase=", pm::phase_name(static_cast<pm::Phase>(a.arg))});
            break;
        }
    }
    if (r.deadline == pm::never) {
        wheel_.cancel(p.timer);
    } else {
        wheel_.start(p.timer, std::max(r.deadline, now));
    }
}

void PathDriver::on_timer(void* ctx, MonoTime now) noexcept
{
    auto& p = *static_cast<Peer*>(ctx);
    p.owner->evaluate(p, pm::Input{.kind = pm::InputKind::deadline}, now);
}

} // namespace styx::engine
