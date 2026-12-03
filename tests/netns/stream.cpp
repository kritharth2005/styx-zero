// styx_netns_stream: a paced, sequence-numbered UDP stream for the interop
// tests (feature 1 M5, §10.4 "rekey during a saturating transfer, with zero
// packet loss across the switch"; paced at a fraction of a measured
// loss-free rate, decisions 0016 and 0017). Test code only.
//
//   send --dst IP:PORT --rate PPS --seconds S --size BYTES
//       Sends u64 little-endian sequence numbers 0, 1, 2, ... in datagrams of
//       BYTES, paced every millisecond: number n is due at start + n / PPS.
//       Prints "start=T" (CLOCK_MONOTONIC seconds, the clock of
//       styx_netns_peer's "t=") before the first datagram, then "sent=N
//       send_errors=E max_late_ms=L", L being how far the pacing ever fell
//       behind its schedule (so how far a sequence number's send time can be
//       from start + n / PPS).
//   recv --port PORT --seconds S [--idle S] [--gaps FILE]
//       Receives until S seconds have passed, or until IDLE seconds pass with
//       nothing after the first datagram. Prints "received=N max=M missing=G
//       duplicates=D", where missing counts sequence numbers below M that
//       never arrived, and the five longest runs of missing numbers. With
//       --gaps, writes every run to FILE, one "FIRST LENGTH" line each, in
//       sequence order (decision 0017: where loss falls relative to a rekey).

#include "styx/core/types.hpp"

#include "netns_util.hpp"

#include <netinet/in.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/types.h>

#include <algorithm>
#include <cstdio>
#include <exception>
#include <format>
#include <fstream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace styx::netns {
namespace {

struct Args {
    std::string mode;
    std::string dst;
    u16 port = 0;
    u64 rate = 1000;
    double seconds = 1;
    double idle = 3;
    usize size = 1392;
    std::string gaps; // recv: file for every gap run
};

Args parse(int argc, char** argv)
{
    std::span<char*> const args(argv, static_cast<usize>(argc));
    if (args.size() < 2) {
        throw std::runtime_error("usage: styx_netns_stream send|recv ...");
    }
    Args a;
    a.mode = args[1];
    for (usize i = 2; i + 1 < args.size(); i += 2) {
        std::string_view const k = args[i];
        std::string const v = args[i + 1];
        if (k == "--dst") {
            a.dst = v;
        } else if (k == "--port") {
            a.port = static_cast<u16>(std::stoul(v));
        } else if (k == "--rate") {
            a.rate = std::stoull(v);
        } else if (k == "--seconds") {
            a.seconds = std::stod(v);
        } else if (k == "--idle") {
            a.idle = std::stod(v);
        } else if (k == "--gaps") {
            a.gaps = v;
        } else if (k == "--size") {
            a.size = std::stoul(v);
        } else {
            throw std::runtime_error("unknown option " + std::string(k));
        }
    }
    if (a.size < 8) {
        throw std::runtime_error("--size must be at least 8");
    }
    return a;
}

int send_mode(Args const& a)
{
    sockaddr_in const dst = parse_endpoint(a.dst);
    Fd const fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        throw_errno("socket");
    }
    std::vector<u8> buf(a.size, 0);
    i64 const start = now_ns();
    auto const total = static_cast<u64>(static_cast<double>(a.rate) * a.seconds);
    u64 seq = 0;
    u64 errors = 0;
    i64 max_late = 0;
    say(std::format("start={:.6f}", static_cast<double>(start) / 1e9));
    for (u64 tick = 0; seq < total; ++tick) {
        // How far behind schedule this millisecond's burst starts.
        max_late = std::max(max_late, now_ns() - (start + (static_cast<i64>(tick) * 1'000'000)));
        // Packets due by the end of this millisecond.
        u64 const due = std::min(total, ((tick + 1) * a.rate) / 1000);
        for (; seq < due; ++seq) {
            for (usize b = 0; b < 8; ++b) {
                buf[b] = static_cast<u8>(seq >> (8U * b));
            }
            // A full socket buffer blocks: the stream never drops on send.
            if (sendto(fd, buf.data(), buf.size(), 0, sockaddr_ptr(dst), sizeof dst) < 0) {
                ++errors;
            }
        }
        sleep_until_ns(start + (static_cast<i64>(tick + 1) * 1'000'000));
    }
    say(std::format("sent={} send_errors={} max_late_ms={:.1f}", seq, errors,
                    static_cast<double>(max_late) / 1e6));
    return errors == 0 ? 0 : 1;
}

struct Run {
    u64 first;
    u64 length;
};

// Runs of missing sequence numbers below `max`, in sequence order.
std::vector<Run> missing_runs(std::vector<u8> const& seen, u64 max)
{
    std::vector<Run> runs;
    for (u64 i = 0; i < max;) {
        if (seen[static_cast<usize>(i)] != 0) {
            ++i;
            continue;
        }
        u64 j = i;
        while (j < max && seen[static_cast<usize>(j)] == 0) {
            ++j;
        }
        runs.push_back({.first = i, .length = j - i});
        i = j;
    }
    return runs;
}

// Where the losses are, as "gap_runs=N [first+length] ...", the five
// longest.
std::string gap_runs(std::vector<Run> runs)
{
    std::ranges::sort(runs, [](Run const& x, Run const& y) { return x.length > y.length; });
    std::string out = std::format("gap_runs={}", runs.size());
    for (usize i = 0; i < std::min<usize>(runs.size(), 5); ++i) {
        out += std::format(" [{}+{}]", runs[i].first, runs[i].length);
    }
    return out;
}

int recv_mode(Args const& a)
{
    Fd const fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        throw_errno("socket");
    }
    grow_rcvbuf(fd, 16 << 20);
    sockaddr_in any{};
    any.sin_family = AF_INET;
    any.sin_port = htons(a.port);
    any.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, sockaddr_ptr(any), sizeof any) != 0) {
        throw_errno("bind");
    }
    std::vector<u8> seen;
    std::vector<u8> buf(65536);
    u64 received = 0;
    u64 duplicates = 0;
    u64 max = 0;
    i64 const deadline = now_ns() + static_cast<i64>(a.seconds * 1e9);
    i64 last = 0;
    for (;;) {
        i64 const now = now_ns();
        if (now >= deadline || (last != 0 && now - last >= static_cast<i64>(a.idle * 1e9))) {
            break;
        }
        pollfd p{.fd = fd, .events = POLLIN, .revents = 0};
        if (poll(&p, 1, 100) <= 0) {
            continue;
        }
        ssize_t const n = recv(fd, buf.data(), buf.size(), MSG_DONTWAIT);
        if (n < 8) {
            continue;
        }
        last = now_ns();
        u64 seq = 0;
        for (usize b = 0; b < 8; ++b) {
            seq |= static_cast<u64>(buf[b]) << (8U * b);
        }
        if (seq >= seen.size()) {
            seen.resize(std::max<usize>(static_cast<usize>(seq) + 1, seen.size() * 2), 0);
        }
        auto& slot = seen[static_cast<usize>(seq)];
        if (slot != 0) {
            ++duplicates;
        } else {
            slot = 1;
            ++received;
        }
        max = std::max(max, seq + 1);
    }
    u64 const missing = max - std::min(max, received);
    say(std::format("received={} max={} missing={} duplicates={}", received, max, missing,
                    duplicates));
    auto const runs = missing_runs(seen, max);
    if (!a.gaps.empty()) {
        std::ofstream out(a.gaps);
        for (auto const& r : runs) {
            out << r.first << ' ' << r.length << '\n';
        }
        if (!out) {
            throw std::runtime_error("cannot write " + a.gaps);
        }
    }
    say(gap_runs(runs));
    return 0;
}

} // namespace
} // namespace styx::netns

int main(int argc, char** argv)
{
    try {
        auto const a = styx::netns::parse(argc, argv);
        if (a.mode == "send") {
            return styx::netns::send_mode(a);
        }
        if (a.mode == "recv") {
            return styx::netns::recv_mode(a);
        }
        throw std::runtime_error("mode must be send or recv");
    } catch (std::exception const& e) {
        (void)std::fputs((std::string("styx_netns_stream: ") + e.what() + "\n").c_str(), stderr);
        return 2;
    }
}
