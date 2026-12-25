// Feature 3 §11.2: epoch cancellation. A peer is disabled at every step of
// the handshake thread's work on one handshake (the fault points of the
// fault-point build, styx/engine/inject.hpp), and the event log the fault
// points keep must show nothing done for the old epoch after the Disable
// returned: no keypair installed, no initiation sent, no keepalive (§4.6
// P5). A second pass re-enables the peer at once after the Disable: then
// whatever follows must belong to the new epoch.
//
// One thread plays control and the handshake thread in turn: the
// LifecycleDriver and the engine's HandshakeServer, on a Runtime built here
// with one worker socket (loopback UDP, no TUN, no root). The remote peer
// is a second Feature 1 HandshakeEngine. The Disable runs inside the fault
// point, which is the interleaving a real control thread could produce at
// that instant. Links the fault-point copy of the engine (built in every
// non-Release build; tests/engine-testhooks/CMakeLists.txt).

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/x25519.hpp"
#include "styx/engine/handshake_thread.hpp"
#include "styx/engine/inject.hpp"
#include "styx/engine/lifecycle_driver.hpp"
#include "styx/engine/runtime.hpp"
#include "styx/engine/shared.hpp"
#include "styx/lifecycle/automaton.hpp"
#include "styx/lifecycle/constants.hpp"
#include "styx/os/clock.hpp"
#include "styx/os/epoll.hpp"
#include "styx/os/fd.hpp"
#include "styx/os/inject.hpp"
#include "styx/proto/constants.hpp"
#include "styx/rt/clock.hpp"
#include "styx/rt/doorbell.hpp"
#include "styx/rt/mpsc_ring.hpp"
#include "styx/rt/spsc_ring.hpp"
#include "styx/rt/timer_wheel.hpp"
#include "styx/session/cookie.hpp"
#include "styx/session/handshake.hpp"
#include "styx/session/index_table.hpp"
#include "styx/session/keypair.hpp"
#include "styx/session/noise.hpp"
#include "styx/session/random.hpp"
#include "styx/session/rcu.hpp"
#include "styx/session/sessions.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/types.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace styx::engine {
namespace {

namespace lc = styx::lifecycle;

// A ring the test cannot run without.
template <typename R>
R must(std::optional<R> r)
{
    if (!r) {
        ADD_FAILURE() << "ring allocation failed";
        std::abort();
    }
    return std::move(*r);
}

// --- the event log --------------------------------------------------------

enum class What : u8 { step, install, initiation_sent, keepalive, disabled };

struct Entry {
    What what = What::step;
    HandshakeStep step = HandshakeStep::request_taken;
    u32 epoch = 0;
};

// What the fault points do: count, log, and at call number `inject_at`
// (1 = the first; 0 = never) run `inject`. Before logging a step they look
// for a keypair installed since the last look, so every install is logged
// at the first step after it.
struct Faults {
    u64 calls = 0;
    u64 inject_at = 0;
    std::function<void()> inject;
    std::function<void()> look;
    std::vector<Entry> log;

    void at(HandshakeStep step, u32 epoch)
    {
        if (look) {
            look();
        }
        log.push_back(Entry{.what = What::step, .step = step, .epoch = epoch});
        if (step == HandshakeStep::initiation_sent) {
            log.push_back(Entry{.what = What::initiation_sent, .epoch = epoch});
        }
        if (++calls == inject_at && inject) {
            inject();
        }
    }
};
Faults* g_faults = nullptr; // NOLINT(*-avoid-non-const-global-variables): the fault points' target

} // namespace

// The fault-point build's hooks. Only the handshake steps do anything here.
void worker_fault_point(u32 /*worker*/) noexcept {}
void steal_fault_point(u32 /*owner*/, u32 /*peer*/) noexcept {}
void nonce_fault_point(u32 /*index*/, u64 /*first*/, u32 /*count*/) noexcept {}
void tun_fault_point(std::span<std::span<u8 const> const> /*pieces*/) noexcept {}
void handshake_fault_point(HandshakeStep step, u32 /*peer*/, u32 epoch) noexcept
{
    if (g_faults != nullptr) {
        g_faults->at(step, epoch);
    }
}

} // namespace styx::engine

namespace styx::os {
bool fault_point(char const* /*call*/) noexcept
{
    return false;
}
} // namespace styx::os

namespace styx::engine {
namespace {

std::array<u8, 32> key_of(u8 tag)
{
    std::array<u8, 32> k{};
    k.fill(tag);
    k[0] = 0x40;
    return k;
}

constexpr std::array<u8, 32> no_psk{};
constexpr PeerId peer0{0};

// A dual-stack UDP socket on an ephemeral loopback port.
os::Fd udp_socket(sockaddr_in6& bound)
{
    int const fd = ::socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    EXPECT_GE(fd, 0);
    int off = 0;
    EXPECT_EQ(::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof off), 0);
    sockaddr_in6 a{};
    a.sin6_family = AF_INET6;
    EXPECT_EQ(::inet_pton(AF_INET6, "::ffff:127.0.0.1", &a.sin6_addr), 1);
    // NOLINTNEXTLINE(*-reinterpret-cast): the sockets API
    EXPECT_EQ(::bind(fd, reinterpret_cast<sockaddr const*>(&a), sizeof a), 0);
    socklen_t len = sizeof bound;
    // NOLINTNEXTLINE(*-reinterpret-cast): the sockets API
    EXPECT_EQ(::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len), 0);
    return os::Fd(fd);
}

session::SourceAddress source_of(sockaddr_in6 const& a)
{
    std::array<u8, 4> v4{};
    std::memcpy(v4.data(), &a.sin6_addr.s6_addr[12], v4.size());
    return session::SourceAddress::v4(v4, ntohs(a.sin6_port));
}

enum class Role : u8 { initiator, responder };
enum class After : u8 { stay_disabled, reenable };

// One run: the engine's peer 0 is the remote. As initiator, peer 0 is
// always-on and the engine initiates; as responder, peer 0 is on-demand and
// the remote initiates.
class Scenario final : public DriverIo {
public:
    Scenario(Role role, Faults& f)
        : role_(role)
        , faults_(f)
    {
        build_runtime();
        remote_indices_ = std::make_unique<session::IndexTable>(1024, remote_rng_);
        remote_sessions_ =
            session::SessionTable::create({.max_peers = 2, .keypair_slots = 16}, *remote_indices_)
                .value();
        remote_ = std::make_unique<session::HandshakeEngine>(
            session::HandshakeEngine::create(session::StaticIdentity::from_private(key_of(2)), {},
                                             remote_rng_, *remote_indices_, *remote_sessions_)
                .value());
        remote_peer_ = remote_->add_peer(rt_.handshake->public_key(), no_psk).value();
        EXPECT_EQ(rt_.handshake->add_peer(remote_->public_key(), no_psk).value(), peer0);
        PeerTable::Immutable& im = rt_.peers->configure(peer0);
        im.public_key = remote_->public_key();
        im.owner = 0;
        im.intent = role == Role::initiator ? lc::Intent::always_on : lc::Intent::on_demand;
        rt_.peers->endpoint(peer0).store(remote_addr_);
        rt_.configured_peers = 1;
        server_ = std::make_unique<HandshakeServer>(rt_, os::Epoll::create().value());
        wheel_ = std::make_unique<rt::TimerWheel>(rt::clock_now());
        driver_ = std::make_unique<LifecycleDriver>(*rt_.peers, *wheel_, *this);
        faults_.look = [this] {
            look_for_installs();
        };
    }
    ~Scenario() override
    {
        faults_.look = nullptr;
        driver_.reset();
        server_.reset();
        session::wait_for_reclamation();
    }
    Scenario(Scenario const&) = delete;
    Scenario& operator=(Scenario const&) = delete;
    Scenario(Scenario&&) = delete;
    Scenario& operator=(Scenario&&) = delete;

    LifecycleDriver& driver() { return *driver_; }
    [[nodiscard]] lc::Intent configured() const
    {
        return role_ == Role::initiator ? lc::Intent::always_on : lc::Intent::on_demand;
    }
    [[nodiscard]] u32 epoch() const { return driver_->state(peer0).epoch; }

    void start()
    {
        driver_->start(1, rt::clock_now());
        if (role_ == Role::responder) {
            auto const m =
                remote_->create_initiation(remote_peer_, rt::clock_now(), os::realtime_now());
            ASSERT_TRUE(m.has_value());
            push_job(*m);
        }
        pump();
    }

    // Runs control, the handshake thread and the remote until nothing
    // moves for 50 ms.
    void pump()
    {
        for (int round = 0; round < 1000; ++round) {
            bool any = server_->serve_requests();
            any = from_remote_socket(0) || any;
            bool const jobs = !rt_.handshake_jobs->empty_before_sleep();
            (void)server_->serve_jobs();
            any = jobs || any;
            any = drain_results() || any;
            look_for_installs();
            if (!any) {
                // Loopback delivery may lag the send: wait a little.
                if (!from_remote_socket(50)) {
                    return;
                }
            }
        }
        ADD_FAILURE() << "the handshake never settled";
    }

    // True if the peer has no keypair in any slot.
    [[nodiscard]] bool slots_empty() const
    {
        session::RcuReadLock const lock;
        auto const s = rt_.sessions->slots(peer0);
        return s.previous == nullptr && s.current == nullptr && s.next == nullptr;
    }
    // Not const: cancel_pending() changes the engine behind the pointer.
    // NOLINTNEXTLINE(readability-make-member-function-const)
    [[nodiscard]] bool pending_left() { return rt_.handshake->cancel_pending(peer0); }

    // --- DriverIo -----------------------------------------------------------

    void request(HandshakeRequest const& r) noexcept override
    {
        bool const pushed = rt_.requests->try_push(r);
        EXPECT_TRUE(pushed);
    }
    bool send_keepalive(PeerId /*peer*/, sockaddr_in6 const& /*to*/,
                        std::string_view /*why*/) noexcept override
    {
        faults_.log.push_back(Entry{.what = What::keepalive, .epoch = epoch()});
        return true;
    }
    void ring_workers() noexcept override {}
    lc::Keys keys(PeerId peer, MonoTime now) noexcept override
    {
        session::RcuReadLock const lock;
        session::Keypair const* k = rt_.sessions->slots(peer).current;
        if (k == nullptr) {
            return {};
        }
        return lc::Keys{.usable = now - k->created < lc::reject_after_time_ns &&
                                  k->send_counter.load(std::memory_order_relaxed) <
                                      proto::reject_after_messages,
                        .created = k->created,
                        .we_initiated = k->we_initiated};
    }
    void fill_random(std::span<u8> out) noexcept override { rng_.fill(out); }

private:
    void build_runtime()
    {
        constexpr usize max_peers = 2;
        rt_.rng = &rng_;
        rt_.peers = std::make_unique<PeerTable>(max_peers, 1);
        rt_.peers->clear_activity(rt::clock_now());
        rt_.indices =
            std::make_unique<session::IndexTable>(index_table_live_for(max_peers, 1), rng_);
        rt_.sessions = session::SessionTable::create({.max_peers = max_peers, .keypair_slots = 16},
                                                     *rt_.indices)
                           .value();
        rt_.gate.peers = rt_.peers.get();
        rt_.gate.initiated_epoch.assign(max_peers, 0);
        rt_.handshake = std::make_unique<session::HandshakeEngine>(
            session::HandshakeEngine::create(
                session::StaticIdentity::from_private(key_of(1)),
                session::HandshakeConfig{
                    .rate_limit = {},
                    .index_policy = {},
                    .install_gate = {.allows = &InstallGateState::allows, .ctx = &rt_.gate}},
                rng_, *rt_.indices, *rt_.sessions)
                .value());
        rt_.handshake_jobs = std::make_unique<rt::MpscRing<HandshakeJob>>(
            must(rt::MpscRing<HandshakeJob>::create(64)));
        rt_.handshake_results = std::make_unique<rt::SpscRing<HandshakeResult>>(
            must(rt::SpscRing<HandshakeResult>::create(64)));
        rt_.requests = std::make_unique<rt::SpscRing<HandshakeRequest>>(
            must(rt::SpscRing<HandshakeRequest>::create(request_kinds * max_peers)));
        rt_.handshake_bell = std::make_unique<rt::Doorbell>(rt::Doorbell::create().value());
        rt_.control_bell = std::make_unique<rt::Doorbell>(rt::Doorbell::create().value());
        sockaddr_in6 local{};
        os::Fd udp = udp_socket(local);
        remote_sock_ = udp_socket(remote_addr_);
        rt_.worker_slots.push_back(std::make_unique<WorkerSlot>(
            0, std::move(udp), os::Fd{}, rt::Doorbell::create().value(),
            must(rt::SpscRing<WorkerEvent>::create(16))));
        local_addr_ = local;
    }

    void push_job(std::span<u8 const> bytes)
    {
        HandshakeJob job{.source = remote_addr_,
                         .arrival_ns = rt::clock_now().ns,
                         .length = static_cast<u16>(bytes.size()),
                         .worker = 0,
                         .bytes = {}};
        std::ranges::copy(bytes, job.bytes.begin());
        EXPECT_TRUE(rt_.handshake_jobs->try_push(job));
    }

    // The remote answers what reached its socket. True if anything did.
    bool from_remote_socket(int wait_ms)
    {
        if (wait_ms > 0) {
            pollfd p{.fd = remote_sock_.get(), .events = POLLIN, .revents = 0};
            if (::poll(&p, 1, wait_ms) <= 0) {
                return false;
            }
        }
        bool any = false;
        std::array<u8, 256> buf{};
        for (;;) {
            ssize_t const n = ::recv(remote_sock_.get(), buf.data(), buf.size(), 0);
            if (n <= 0) {
                return any;
            }
            any = true;
            std::span<u8 const> const d(buf.data(), static_cast<usize>(n));
            MonoTime const now = rt::clock_now();
            if (buf[0] == 1) {
                auto const o = remote_->on_initiation(d, source_of(local_addr_), false, now);
                if (o.kind == session::Outcome::Kind::send_response) {
                    push_job(o.response);
                }
            } else if (buf[0] == 2) {
                (void)remote_->on_response(d, source_of(local_addr_), false, now);
            }
        }
    }

    bool drain_results()
    {
        bool any = false;
        HandshakeResult r;
        while (rt_.handshake_results->try_pop(r)) {
            any = true;
            driver_->on_handshake_result(r, rt::clock_now());
        }
        MonoTime const now = rt::clock_now();
        wheel_->advance(now);
        return any;
    }

    void look_for_installs()
    {
        session::RcuReadLock const lock;
        auto const s = rt_.sessions->slots(peer0);
        for (session::Keypair const* k : {s.previous, s.current, s.next}) {
            if (k == nullptr || !seen_.insert(k->local_index).second) {
                continue;
            }
            // The epoch it was installed for: the initiation's, or for a
            // responder's keypair, the epoch published when it was made.
            u32 const e = k->we_initiated ? rt_.gate.initiated_epoch.at(0)
                                          : rt_.peers->control(peer0).epoch.load();
            faults_.log.push_back(Entry{.what = What::install, .epoch = e});
        }
    }

    Role role_;
    Faults& faults_;
    session::RcuThread rcu_;
    session::SystemRandom rng_;
    session::SystemRandom remote_rng_;
    Runtime rt_;
    sockaddr_in6 local_addr_{};
    sockaddr_in6 remote_addr_{};
    os::Fd remote_sock_;
    std::unique_ptr<session::IndexTable> remote_indices_;
    std::unique_ptr<session::SessionTable> remote_sessions_;
    std::unique_ptr<session::HandshakeEngine> remote_;
    PeerId remote_peer_{};
    std::unique_ptr<HandshakeServer> server_;
    std::unique_ptr<rt::TimerWheel> wheel_;
    std::unique_ptr<LifecycleDriver> driver_;
    std::set<u32> seen_;
};

[[nodiscard]] std::string describe(std::vector<Entry> const& log)
{
    static constexpr std::array<char const*, 6> steps{"request_taken",   "initiation_built",
                                                      "initiation_sent", "job_taken",
                                                      "install_check",   "result_ready"};
    std::string out;
    for (Entry const& e : log) {
        switch (e.what) {
        case What::step:
            out += steps.at(static_cast<usize>(e.step));
            break;
        case What::install:
            out += "INSTALL";
            break;
        case What::initiation_sent:
            out += "SENT";
            break;
        case What::keepalive:
            out += "KEEPALIVE";
            break;
        case What::disabled:
            out += "--DISABLED--";
            break;
        }
        out += "(" + std::to_string(e.epoch) + ") ";
    }
    return out;
}

// A clean handshake, for the number of fault-point calls it makes, and a
// check that it completes and is confirmed.
u64 clean_run(Role role)
{
    Faults f;
    g_faults = &f;
    {
        Scenario s(role, f);
        s.start();
        EXPECT_EQ(std::ranges::count(f.log, What::install, &Entry::what), 1) << describe(f.log);
        // A responder's keypair waits in `next` for the remote's first data,
        // which this test does not send.
        if (role == Role::initiator) {
            EXPECT_EQ(s.driver().state(peer0).phase, lc::Phase::established) << describe(f.log);
            EXPECT_EQ(std::ranges::count(f.log, What::initiation_sent, &Entry::what), 1);
            EXPECT_EQ(std::ranges::count(f.log, What::keepalive, &Entry::what), 1)
                << "the initiator's confirmation";
        }
        s.driver().sweep(rt::clock_now());
        EXPECT_EQ(s.driver().sweep_corrections(), 0U);
    }
    g_faults = nullptr;
    return f.calls;
}

void disable_at_every_step(Role role, After after)
{
    u64 const steps = clean_run(role);
    // Initiator: request_taken, initiation_built, initiation_sent, then
    // job_taken, install_check and result_ready for the response, and one
    // result_ready each for initiation_sent. Responder: job_taken,
    // install_check, result_ready.
    ASSERT_GE(steps, role == Role::initiator ? 7U : 3U);
    for (u64 k = 1; k <= steps; ++k) {
        SCOPED_TRACE("disabled at fault-point call " + std::to_string(k) + " of " +
                     std::to_string(steps));
        Faults f;
        g_faults = &f;
        {
            Scenario s(role, f);
            u32 disabled_epoch = 0;
            f.inject_at = k;
            f.inject = [&] {
                MonoTime const now = rt::clock_now();
                (void)s.driver().set_intent(peer0, lc::Intent::disabled, now);
                disabled_epoch = s.epoch();
                f.log.push_back(Entry{.what = What::disabled, .epoch = disabled_epoch});
                if (after == After::reenable) {
                    (void)s.driver().set_intent(peer0, s.configured(), now);
                }
            };
            s.start();
            ASSERT_NE(disabled_epoch, 0U) << "the Disable never ran: " << describe(f.log);
            u32 const final_epoch = s.epoch();
            // Everything after the Disable returned.
            auto const from = std::ranges::find(f.log, What::disabled, &Entry::what);
            for (auto it = from; it != f.log.end(); ++it) {
                bool const acts = it->what == What::install || it->what == What::initiation_sent ||
                                  it->what == What::keepalive;
                if (!acts) {
                    continue;
                }
                if (after == After::stay_disabled) {
                    ADD_FAILURE() << "acted for a disabled peer: " << describe(f.log);
                } else {
                    EXPECT_EQ(it->epoch, final_epoch)
                        << "acted for an old epoch: " << describe(f.log);
                }
            }
            if (after == After::stay_disabled) {
                // The Disable was served: no keypair, no pending state.
                EXPECT_EQ(s.driver().state(peer0).phase, lc::Phase::disabled);
                EXPECT_TRUE(s.slots_empty()) << describe(f.log);
                EXPECT_FALSE(s.pending_left()) << describe(f.log);
            }
            s.driver().sweep(rt::clock_now());
            EXPECT_EQ(s.driver().sweep_corrections(), 0U);
        }
        g_faults = nullptr;
    }
}

TEST(EpochCancellation, InitiatorDisabledAtEveryStepActsNoMore)
{
    disable_at_every_step(Role::initiator, After::stay_disabled);
}

TEST(EpochCancellation, InitiatorReenabledAtEveryStepActsOnlyForTheNewEpoch)
{
    disable_at_every_step(Role::initiator, After::reenable);
}

TEST(EpochCancellation, ResponderDisabledAtEveryStepActsNoMore)
{
    disable_at_every_step(Role::responder, After::stay_disabled);
}

TEST(EpochCancellation, ResponderReenabledAtEveryStepActsOnlyForTheNewEpoch)
{
    disable_at_every_step(Role::responder, After::reenable);
}

} // namespace
} // namespace styx::engine
