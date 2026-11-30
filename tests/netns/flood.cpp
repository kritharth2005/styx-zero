// styx_netns_flood: holds a stock WireGuard responder "under load" for the
// cookie scenario (feature 1 M5, §10.4). Test code only.
//
//   styx_netns_flood --target IP:PORT --public B64 --source IP --seconds S
//
// Sends initiations whose mac1 is valid for the target's static key and whose
// body is random. Each is queued for the target's handshake workers. Once the
// queue is long enough (Linux: 512, wireguard-go: 128), the target is under
// load for at least a second and answers every initiation without a valid
// mac2 with a cookie reply, cheaply. Too slow a flood never gets there; too
// fast a flood fills the queue (Linux: 4096, wireguard-go: 1024) and the
// target drops every initiation, the peer under test's included.
//
// So the rate adapts, every 100 ms, from the cookie replies that come back:
// none means "not under load": raise the rate; fewer than 90% of what was
// sent means "queue overflowing": lower it; otherwise hold. The thresholds
// and the target's speed are not needed. The flood uses its own source
// address, so per-source rate limiting and cookies for it never touch the
// peer under test. Prints one line per second: rate, sent, replies.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/proto/constants.hpp"
#include "styx/session/cookie.hpp"
#include "styx/session/random.hpp"

#include "netns_util.hpp"

#include <netinet/in.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/uio.h> // IWYU pragma: keep (struct iovec; tidy maps it to a glibc bits/ header)

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <exception>
#include <format>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace styx::netns {
namespace {

constexpr usize templates = 1024;
constexpr usize batch = 64;
constexpr double start_rate = 20'000;
constexpr double min_rate = 1'000;
constexpr double max_rate = 4'000'000;
constexpr i64 window_ns = 100'000'000;
constexpr i64 tick_ns = 1'000'000;

struct FloodArgs {
    std::string target;
    std::string pub;
    std::string source;
    double seconds = 1;
};

FloodArgs parse(int argc, char** argv)
{
    std::span<char*> const args(argv, static_cast<usize>(argc));
    FloodArgs a;
    for (usize i = 1; i + 1 < args.size(); i += 2) {
        std::string_view const k = args[i];
        std::string const v = args[i + 1];
        if (k == "--target") {
            a.target = v;
        } else if (k == "--public") {
            a.pub = v;
        } else if (k == "--source") {
            a.source = v;
        } else if (k == "--seconds") {
            a.seconds = std::stod(v);
        } else {
            throw std::runtime_error("unknown option " + std::string(k));
        }
    }
    if (a.target.empty() || a.pub.empty() || a.source.empty()) {
        throw std::runtime_error("usage: styx_netns_flood --target IP:PORT --public B64 "
                                 "--source IP --seconds S");
    }
    return a;
}

// Random initiations with a valid mac1 (and no mac2) for the target.
std::vector<std::array<u8, proto::initiation_size>> make_initiations(std::string const& pub)
{
    session::SystemRandom rng;
    session::CookieGenerator macs(decode_key(pub));
    std::vector<std::array<u8, proto::initiation_size>> msgs(templates);
    for (auto& m : msgs) {
        rng.fill(m);
        m[0] = static_cast<u8>(proto::MessageType::initiation);
        m[1] = m[2] = m[3] = 0;
        macs.add_macs(m, MonoTime{now_ns()});
    }
    return msgs;
}

// The controller: no replies means not under load yet; fewer than 90% means
// the target's queue overflows.
struct Window {
    u64 sent = 0;
    u64 replies = 0;
};

double next_rate(double rate, Window w) noexcept
{
    if (w.replies == 0) {
        return std::min(max_rate, rate * 1.5);
    }
    if (static_cast<double>(w.replies) < 0.9 * static_cast<double>(w.sent)) {
        return std::max(min_rate, rate * 0.8);
    }
    return rate;
}

class Sender {
public:
    Sender(int fd, sockaddr_in dst, std::vector<std::array<u8, proto::initiation_size>> msgs)
        : fd_(fd)
        , dst_(dst)
        , msgs_(std::move(msgs))
    {
    }

    // Sends up to `n` (at most one batch); returns how many went.
    u64 send(usize n)
    {
        n = std::min(n, batch);
        for (usize i = 0; i < n; ++i) {
            auto& m = msgs_[next_++ % msgs_.size()];
            // NOLINTNEXTLINE(misc-include-cleaner): <sys/uio.h> is the public header
            iov_.at(i) = iovec{.iov_base = m.data(), .iov_len = m.size()};
            hdrs_.at(i).msg_hdr = msghdr{.msg_name = &dst_,
                                         .msg_namelen = sizeof dst_,
                                         .msg_iov = &iov_.at(i),
                                         .msg_iovlen = 1,
                                         .msg_control = nullptr,
                                         .msg_controllen = 0,
                                         .msg_flags = 0};
        }
        int const k = sendmmsg(fd_, hdrs_.data(), static_cast<unsigned>(n), 0);
        return k > 0 ? static_cast<u64>(k) : 0;
    }

private:
    int fd_;
    sockaddr_in dst_;
    std::vector<std::array<u8, proto::initiation_size>> msgs_;
    std::array<mmsghdr, batch> hdrs_{};
    std::array<iovec, batch> iov_{}; // NOLINT(misc-include-cleaner): see the include
    usize next_ = 0;
};

int run(FloodArgs const& a)
{
    sockaddr_in const src = parse_endpoint(a.source + ":0");
    Fd const fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0 || bind(fd, sockaddr_ptr(src), sizeof src) != 0) {
        throw_errno("flood socket");
    }
    grow_rcvbuf(fd, 32 << 20);
    Sender sender(fd, parse_endpoint(a.target), make_initiations(a.pub));

    std::atomic<u64> replies{0};
    std::atomic<bool> done{false};
    std::thread receiver([&] {
        std::array<u8, 2048> buf{};
        while (!done.load(std::memory_order_relaxed)) {
            pollfd p{.fd = fd, .events = POLLIN, .revents = 0};
            if (poll(&p, 1, 50) <= 0) {
                continue;
            }
            while (recv(fd, buf.data(), buf.size(), MSG_DONTWAIT) > 0) {
                replies.fetch_add(1, std::memory_order_relaxed);
            }
        }
    });

    i64 const start = now_ns();
    i64 const deadline = start + static_cast<i64>(a.seconds * 1e9);
    double rate = start_rate;
    double owed = 0;
    u64 sent = 0;
    u64 window_sent = 0;
    u64 window_base = 0;
    i64 window_start = start;
    i64 last_report = start;
    for (i64 tick = start; now_ns() < deadline;) {
        // Pace in 1 ms ticks.
        owed += rate / 1000.0;
        while (owed >= 1.0) {
            u64 const k = sender.send(static_cast<usize>(owed));
            if (k == 0) {
                break;
            }
            sent += k;
            window_sent += k;
            owed -= static_cast<double>(k);
        }
        tick += tick_ns;
        sleep_until_ns(tick);
        i64 const now = now_ns();
        if (now - window_start >= window_ns) {
            u64 const r = replies.load(std::memory_order_relaxed);
            rate = next_rate(rate, {.sent = window_sent, .replies = r - window_base});
            window_base = r;
            window_sent = 0;
            window_start = now;
        }
        if (now - last_report >= ns_per_second) {
            say(std::format("t={:.1f} rate={:.0f} sent={} replies={}",
                            static_cast<double>(now - start) / 1e9, rate, sent, replies.load()));
            last_report = now;
        }
    }
    done.store(true);
    receiver.join();
    return 0;
}

} // namespace
} // namespace styx::netns

int main(int argc, char** argv)
{
    try {
        return styx::netns::run(styx::netns::parse(argc, argv));
    } catch (std::exception const& e) {
        (void)std::fputs((std::string("styx_netns_flood: ") + e.what() + "\n").c_str(), stderr);
        return 2;
    }
}
