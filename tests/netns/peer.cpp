// styx_netns_peer: one Styx endpoint for the interop tests (feature 1 M5,
// §10.4). Test-only: it drives the library over a plain UDP socket and a TUN
// device in the current network namespace. It is not production code.
//
// One thread, one poll() loop over the TUN device and the UDP socket. The
// library owns the protocol; this file only moves bytes and stands in for
// the timers of feature 3 with the smallest set the scenarios need:
// handshake retry after REKEY_TIMEOUT (5 s, no jitter), rekey when the
// library says `rekey_wanted`, the initiator's confirmation keepalive, and
// the passive keepalive after KEEPALIVE_TIMEOUT (10 s). Decision 0016.
//
// Events go to stdout, one line each, "t=<seconds> <event> [key=value...]",
// for tests/netns/run.sh to wait on. Never packet contents or keys.
//
// Signals: SIGUSR1 steps the wall clock back one hour and starts a new
// handshake; SIGUSR2 starts a handshake now; SIGTERM/SIGINT print a summary
// and exit.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/proto/constants.hpp"
#include "styx/proto/messages.hpp"
#include "styx/session/allowed_ips.hpp"
#include "styx/session/cookie.hpp"
#include "styx/session/handshake.hpp"
#include "styx/session/index_table.hpp"
#include "styx/session/noise.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/random.hpp"
#include "styx/session/rcu.hpp"
#include "styx/session/sessions.hpp"

#include "netns_util.hpp"

#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <netinet/in.h>
#include <signal.h> // NOLINT(modernize-deprecated-headers): sigaction is POSIX
#include <sys/ioctl.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h> // NOLINT(modernize-deprecated-headers): clock_gettime is POSIX
#include <unistd.h>

#include <array>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <deque>
#include <exception>
#include <format>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace styx::netns {
namespace {

using session::CommitKind;
using session::DropReason;
using session::Outcome;
using session::PeerId;
using session::RxDrop;
using session::SendStatus;
using session::SourceAddress;

constexpr i64 rekey_timeout_ns = proto::rekey_timeout_s * ns_per_s;
constexpr i64 keepalive_timeout_ns = proto::keepalive_timeout_s * ns_per_s;
constexpr usize max_queued = 4096; // packets held while no keypair can send

// Set by the signal handler, which can reach nothing but globals.
// NOLINTBEGIN(cppcoreguidelines-avoid-non-const-global-variables)
std::sig_atomic_t volatile g_step_back = 0;
std::sig_atomic_t volatile g_initiate = 0;
std::sig_atomic_t volatile g_stop = 0;
// NOLINTEND(cppcoreguidelines-avoid-non-const-global-variables)

extern "C" void on_signal(int sig)
{
    if (sig == SIGUSR1) {
        g_step_back = 1;
    } else if (sig == SIGUSR2) {
        g_initiate = 1;
    } else {
        g_stop = 1;
    }
}

struct Options {
    std::string tun;
    std::string private_key; // base64, as `wg genkey` prints
    std::string peer_public; // base64
    std::string psk;         // base64, optional
    std::optional<sockaddr_in> endpoint;
    u16 listen_port = 51820;
    std::vector<std::string> allowed_ips;
    u32 mtu = 1420;
    bool initiate_at_start = false;
    bool under_load = false; // §10.4: force the responder's cookie path
};

Options parse(int argc, char** argv)
{
    Options o;
    std::span<char*> const args(argv, static_cast<usize>(argc));
    for (usize i = 1; i < args.size(); ++i) {
        std::string_view const a = args[i];
        auto value = [&]() -> std::string {
            if (i + 1 >= args.size()) {
                throw std::runtime_error(std::string(a) + " needs a value");
            }
            return args[++i];
        };
        if (a == "--tun") {
            o.tun = value();
        } else if (a == "--private-key") {
            o.private_key = value();
        } else if (a == "--peer") {
            o.peer_public = value();
        } else if (a == "--psk") {
            o.psk = value();
        } else if (a == "--endpoint") {
            o.endpoint = parse_endpoint(value());
        } else if (a == "--listen-port") {
            o.listen_port = static_cast<u16>(std::stoul(value()));
        } else if (a == "--allowed-ip") {
            o.allowed_ips.push_back(value());
        } else if (a == "--mtu") {
            o.mtu = static_cast<u32>(std::stoul(value()));
        } else if (a == "--initiate") {
            o.initiate_at_start = true;
        } else if (a == "--under-load") {
            o.under_load = true;
        } else {
            throw std::runtime_error("unknown option " + std::string(a));
        }
    }
    if (o.tun.empty() || o.private_key.empty() || o.peer_public.empty() || o.allowed_ips.empty()) {
        throw std::runtime_error(
            "usage: styx_netns_peer --tun NAME --private-key B64 --peer B64 --allowed-ip CIDR "
            "[--psk B64] [--endpoint IP:PORT] [--listen-port N] [--mtu N] [--initiate] "
            "[--under-load]");
    }
    return o;
}

int open_tun(std::string const& name)
{
    // open(2) is variadic for its optional mode; none is passed.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg)
    int const fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        throw_errno("open /dev/net/tun");
    }
    ifreq ifr{};
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    if (name.size() >= sizeof(ifr.ifr_name)) {
        throw std::runtime_error("TUN name too long");
    }
    std::memcpy(static_cast<void*>(&ifr.ifr_name[0]), name.data(), name.size());
    // ioctl(2) is variadic by definition.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg)
    if (ioctl(fd, TUNSETIFF, &ifr) != 0) {
        throw_errno("TUNSETIFF " + name);
    }
    return fd;
}

int open_udp(u16 port)
{
    int const fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        throw_errno("socket");
    }
    // Room for the bursts that queue while the loop computes a handshake.
    grow_rcvbuf(fd, 16 << 20);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, sockaddr_ptr(a), sizeof a) != 0) {
        throw_errno("bind UDP " + std::to_string(port));
    }
    return fd;
}

SourceAddress source_of(sockaddr_in const& a)
{
    std::array<u8, 4> ip{};
    std::memcpy(ip.data(), &a.sin_addr.s_addr, 4);
    return SourceAddress::v4(ip, ntohs(a.sin_port));
}

MonoTime mono_now()
{
    return MonoTime{now_ns()};
}

// "t=<monotonic seconds> <what> [detail]" on stdout, for run.sh.
void event(std::string_view what, std::string const& detail = {})
{
    say(std::format("t={:.6f} {}{}{}", static_cast<double>(mono_now().ns) / 1e9, what,
                    detail.empty() ? "" : " ", detail));
}

std::string_view drop_name(DropReason r)
{
    switch (r) {
    case DropReason::malformed:
        return "malformed";
    case DropReason::bad_mac1:
        return "bad_mac1";
    case DropReason::rate_limited:
        return "rate_limited";
    case DropReason::decryption_failed:
        return "decryption_failed";
    case DropReason::all_zero_dh:
        return "all_zero_dh";
    case DropReason::unknown_peer:
        return "unknown_peer";
    case DropReason::stale_timestamp:
        return "stale_timestamp";
    case DropReason::flood:
        return "flood";
    case DropReason::unknown_index:
        return "unknown_index";
    case DropReason::no_index:
        return "no_index";
    case DropReason::no_keypair:
        return "no_keypair";
    }
    return "?";
}

std::string_view rx_drop_name(RxDrop r)
{
    switch (r) {
    case RxDrop::malformed:
        return "malformed";
    case RxDrop::unknown_index:
        return "unknown_index";
    case RxDrop::expired:
        return "expired";
    case RxDrop::replay:
        return "replay";
    case RxDrop::auth_failed:
        return "auth_failed";
    case RxDrop::bad_inner_packet:
        return "bad_inner_packet";
    case RxDrop::not_allowed:
        return "not_allowed";
    }
    return "?";
}

class Peer {
public:
    explicit Peer(Options opts)
        : opts_(std::move(opts))
        , indices_(64, rng_)
        , sessions_(session::SessionTable::create({.max_peers = 1}, indices_).value())
        , engine_(session::HandshakeEngine::create(
                      session::StaticIdentity::from_private(decode_key(opts_.private_key)), {},
                      rng_, indices_, *sessions_)
                      .value())
        , tun_(open_tun(opts_.tun))
        , udp_(open_udp(opts_.listen_port))
        , endpoint_(opts_.endpoint)
        , rx_(65536)
        , tx_(session::SessionTable::tx_buffer_size(65535))
    {
        std::array<u8, 32> psk{};
        if (!opts_.psk.empty()) {
            psk = decode_key(opts_.psk);
        }
        peer_ = engine_.add_peer(decode_key(opts_.peer_public), psk).value();
        std::vector<session::IpPrefix> prefixes;
        for (auto const& text : opts_.allowed_ips) {
            auto p = session::IpPrefix::parse(text);
            if (!p) {
                throw std::runtime_error("bad --allowed-ip " + text);
            }
            prefixes.push_back(*p);
        }
        if (!sessions_->set_allowed_ips(peer_, prefixes)) {
            throw std::runtime_error("set_allowed_ips");
        }
    }

    int run()
    {
        event("ready", "listen_port=" + std::to_string(opts_.listen_port));
        if (opts_.initiate_at_start) {
            initiate(mono_now(), true);
        }
        std::array<pollfd, 2> fds{pollfd{.fd = tun_, .events = POLLIN, .revents = 0},
                                  pollfd{.fd = udp_, .events = POLLIN, .revents = 0}};
        while (g_stop == 0) {
            int const n = poll(fds.data(), fds.size(), 50);
            if (n < 0 && errno != EINTR) {
                throw_errno("poll");
            }
            MonoTime const now = mono_now();
            signals(now);
            if (n > 0 && (fds[1].revents & POLLIN) != 0) {
                drain_udp();
            }
            if (n > 0 && (fds[0].revents & POLLIN) != 0) {
                drain_tun();
            }
            timers(mono_now());
        }
        summary();
        return 0;
    }

private:
    void count(std::string const& what) { ++counters_[what]; }

    WallTime wall_now() const
    {
        timespec ts{};
        // <time.h> is included; tidy attributes CLOCK_REALTIME to <linux/time.h>,
        // which <linux/if.h> also pulls in.
        (void)clock_gettime(CLOCK_REALTIME, &ts); // NOLINT(misc-include-cleaner)
        return WallTime{.unix_seconds = static_cast<i64>(ts.tv_sec) + wall_offset_s_,
                        .nanoseconds = static_cast<u32>(ts.tv_nsec)};
    }

    void send_to(sockaddr_in const& to, std::span<u8 const> bytes)
    {
        ssize_t const n = sendto(udp_, bytes.data(), bytes.size(), 0, sockaddr_ptr(to), sizeof to);
        if (n < 0) {
            count("udp_send_error");
        }
    }

    void signals(MonoTime now)
    {
        if (g_step_back != 0) {
            g_step_back = 0;
            wall_offset_s_ -= 3600;
            event("wall-clock-stepped-back", "offset_s=" + std::to_string(wall_offset_s_));
            initiate(now, true);
        }
        if (g_initiate != 0) {
            g_initiate = 0;
            initiate(now, true);
        }
    }

    // Starts a handshake unless one is pending and younger than REKEY_TIMEOUT.
    void initiate(MonoTime now, bool force)
    {
        if (!endpoint_) {
            return; // a responder that has not heard from its peer yet
        }
        if (pending_ && !force && now - last_initiation_ < rekey_timeout_ns) {
            return;
        }
        auto const msg = engine_.create_initiation(peer_, now, wall_now());
        if (!msg) {
            event("initiation-failed");
            return;
        }
        send_to(*endpoint_, *msg);
        pending_ = true;
        last_initiation_ = now;
        auto const behind = engine_.timestamps(peer_).wall_clock_behind_count();
        event("initiation-sent", "wall_clock_behind=" + std::to_string(behind));
    }

    void drain_udp()
    {
        for (int i = 0; i < 256; ++i) {
            sockaddr_in from{};
            socklen_t len = sizeof from;
            ssize_t const n =
                recvfrom(udp_, rx_.data(), rx_.size(), MSG_DONTWAIT, sockaddr_ptr(from), &len);
            if (n < 0) {
                return;
            }
            on_datagram(std::span{rx_}.first(static_cast<usize>(n)), from, mono_now());
        }
    }

    void on_datagram(std::span<u8> d, sockaddr_in const& from, MonoTime now)
    {
        auto const type = proto::classify(d);
        if (!type) {
            count("udp_unclassified");
            return;
        }
        SourceAddress const src = source_of(from);
        switch (*type) {
        case proto::MessageType::initiation: {
            if (pending_) {
                event("initiation-received-while-pending");
            }
            auto const o = engine_.on_initiation(d, src, opts_.under_load, now);
            if (o.kind == Outcome::Kind::send_cookie_reply) {
                send_to(from, o.cookie_reply);
                event("cookie-reply-sent");
            } else if (o.kind == Outcome::Kind::send_response) {
                endpoint_ = from;
                send_to(from, o.response);
                event("responded");
            } else {
                handshake_drop(o);
            }
            return;
        }
        case proto::MessageType::response: {
            auto const o = engine_.on_response(d, src, opts_.under_load, now);
            if (o.kind == Outcome::Kind::send_cookie_reply) {
                send_to(from, o.cookie_reply);
                event("cookie-reply-sent");
            } else if (o.kind == Outcome::Kind::session_established) {
                pending_ = false;
                endpoint_ = from;
                event("established");
                bool const had_data = !queue_.empty();
                flush(now);
                if (!had_data && o.needs_confirmation) {
                    keepalive(now, "confirmation");
                }
            } else {
                handshake_drop(o);
            }
            return;
        }
        case proto::MessageType::cookie_reply: {
            auto const o = engine_.on_cookie_reply(d, now);
            if (o.kind == Outcome::Kind::cookie_stored) {
                event("cookie-stored");
                // Test-only shortcut: retry at once, while the responder is
                // still under load, rather than after REKEY_TIMEOUT.
                initiate(now, true);
            } else {
                handshake_drop(o);
            }
            return;
        }
        case proto::MessageType::data:
            on_data(d, from, now);
            return;
        }
    }

    static void handshake_drop(Outcome const& o)
    {
        event("handshake-drop", "reason=" + std::string(drop_name(o.reason)));
    }

    void on_data(std::span<u8> d, sockaddr_in const& from, MonoTime now)
    {
        session::RcuReadLock const lock;
        auto const rx = sessions_->decrypt(d, now);
        if (!rx) {
            count("rx_drop_" + std::string(rx_drop_name(rx.error())));
            return;
        }
        auto const c = sessions_->commit(*rx, now);
        if (!c.authenticated) {
            count("rx_drop_" + std::string(rx_drop_name(c.reason)));
            return;
        }
        if (c.endpoint_candidate) {
            endpoint_ = from;
        }
        if (c.promoted) {
            event("promoted");
        }
        if (c.kind == CommitKind::keepalive) {
            ++keepalives_rx_;
            if (keepalives_rx_ <= 3) {
                event("keepalive-rx");
            }
        } else if (c.kind == CommitKind::deliver) {
            count("rx_data");
            if (!received_since_send_) {
                first_unanswered_rx_ = now; // keepalives do not arm the timer
            }
            received_since_send_ = true;
            if (write(tun_, c.packet.data(), c.packet.size()) < 0) {
                count("tun_write_error");
            }
        } else {
            count("rx_drop_" + std::string(rx_drop_name(c.reason)));
        }
        if (c.rekey_wanted) {
            initiate(now, false);
        }
        if (c.promoted) {
            flush(now);
        }
    }

    void drain_tun()
    {
        for (int i = 0; i < 256; ++i) {
            auto const inner = std::span{tx_}.subspan(proto::data_header_size, 65535);
            ssize_t const n = read(tun_, inner.data(), inner.size());
            if (n <= 0) {
                return;
            }
            MonoTime const now = mono_now();
            if (!send_inner(static_cast<u32>(n), now)) {
                if (queue_.size() < max_queued) {
                    queue_.emplace_back(inner.begin(), inner.begin() + n);
                } else {
                    count("queue_full_drop");
                }
                initiate(now, false);
            }
        }
    }

    // Encrypts tx_[16, 16 + len) and sends it. False if no keypair can send.
    bool send_inner(u32 len, MonoTime now)
    {
        if (!endpoint_) {
            return false;
        }
        session::TxPacket pkt{.buffer =
                                  std::span{tx_}.first(session::SessionTable::tx_buffer_size(len)),
                              .inner_len = len,
                              .wire_len = 0};
        session::SendResult r;
        {
            session::RcuReadLock const lock;
            r = sessions_->encrypt(peer_, std::span{&pkt, 1}, opts_.mtu, now);
        }
        if (r.status != SendStatus::ok) {
            return false;
        }
        send_to(*endpoint_, std::span{tx_}.first(pkt.wire_len));
        last_send_ = now;
        received_since_send_ = false;
        if (len > 0) {
            count("tx_data");
        }
        if (r.rekey_wanted) {
            if (!rekey_reported_) {
                event("rekey-wanted");
                rekey_reported_ = true;
            }
            initiate(now, false);
        } else {
            rekey_reported_ = false;
        }
        return true;
    }

    void flush(MonoTime now)
    {
        while (!queue_.empty()) {
            auto const& p = queue_.front();
            std::memcpy(&tx_[proto::data_header_size], p.data(), p.size());
            if (!send_inner(static_cast<u32>(p.size()), now)) {
                return;
            }
            queue_.pop_front();
        }
    }

    void keepalive(MonoTime now, std::string_view why)
    {
        if (send_inner(0, now)) {
            ++keepalives_tx_;
            if (keepalives_tx_ <= 3) {
                event("keepalive-tx", "why=" + std::string(why));
            }
        }
    }

    void timers(MonoTime now)
    {
        if (pending_ && now - last_initiation_ >= rekey_timeout_ns) {
            event("initiation-retry");
            initiate(now, true);
        }
        // Passive keepalive: data arrived and nothing went back for 10 s
        // (as WireGuard: armed by the first unanswered data packet).
        if (received_since_send_ && now - first_unanswered_rx_ >= keepalive_timeout_ns) {
            keepalive(now, "passive");
        }
    }

    void summary()
    {
        std::string s = "keepalives_rx=" + std::to_string(keepalives_rx_) +
                        " keepalives_tx=" + std::to_string(keepalives_tx_) +
                        " queued=" + std::to_string(queue_.size());
        for (auto const& [k, v] : counters_) {
            s += " " + k + "=" + std::to_string(v);
        }
        event("summary", s);
    }

    Options opts_;
    session::RcuThread rcu_;
    session::SystemRandom rng_;
    session::IndexTable indices_;
    std::unique_ptr<session::SessionTable> sessions_;
    session::HandshakeEngine engine_;
    PeerId peer_{};
    Fd tun_;
    Fd udp_;
    std::optional<sockaddr_in> endpoint_;
    std::vector<u8> rx_;
    std::vector<u8> tx_;
    std::deque<std::vector<u8>> queue_;
    std::map<std::string, u64> counters_;
    i64 wall_offset_s_ = 0;
    bool pending_ = false;
    MonoTime last_initiation_{};
    MonoTime last_send_{};
    MonoTime first_unanswered_rx_{};
    bool received_since_send_ = false;
    bool rekey_reported_ = false;
    u64 keepalives_rx_ = 0;
    u64 keepalives_tx_ = 0;
};

} // namespace
} // namespace styx::netns

int main(int argc, char** argv)
{
    try {
        struct sigaction sa{};
        sa.sa_handler = styx::netns::on_signal; // no SA_RESTART: poll() returns EINTR
        for (int const sig : {SIGUSR1, SIGUSR2, SIGTERM, SIGINT}) {
            (void)sigaction(sig, &sa, nullptr);
        }
        styx::netns::Peer peer(styx::netns::parse(argc, argv));
        return peer.run();
    } catch (std::exception const& e) {
        (void)std::fputs((std::string("styx_netns_peer: ") + e.what() + "\n").c_str(), stderr);
        return 2;
    }
}
