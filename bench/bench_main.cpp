// Micro-benchmarks for the feature 1 hot paths (section 11), and the handshake rate.
//
// Cases:
//   aead/<payload>    the AEAD alone, in place: the floor under rx/ and tx/
//   rx/<payload>      decrypt() + commit() per packet, 64, 512 and 1420-byte
//                     payloads, single core
//   tx/batch<N>       encrypt() of a batch of N = 1, 8, 64 packets of 1420
//                     bytes, reported per packet
//   tx-mt/<T>x<N>     T threads encrypting batches of N on one keypair at
//                     once: the cost of sharing send_counter (§5)
//   handshake/full    create_initiation + on_initiation + on_response on one
//                     core, not under load; also reports the responder's share
//   lifecycle/step-*  feature 3's step() over recorded trace inputs, and a
//                     quiet deadline in Established alone (§14: < 200 ns)
//
// Method (Hoefler and Belli, SC 2015): each case runs `reps` repetitions of a
// fixed number of operations after a warm-up; the report gives the median
// and the interquartile range over repetitions, per operation, in
// nanoseconds and (when perf_event_open allows it) in core cycles counted in
// user mode. The header records the CPU, compiler, flags, pinning and
// frequency-scaling state. Every measured region also counts heap
// allocations, which must be zero (invariant 9).
//
// Usage: styx_bench [--quick] [--cpu N] [--csv]
//   --quick  few repetitions (the ctest smoke run, all presets)
//   --cpu N  pin the measuring thread to CPU N (default: the current CPU)
//   --csv    machine-readable rows after the table

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/aead.hpp"
#include "styx/crypto/secret.hpp"
#include "styx/engine/inflight_table.hpp"
#include "styx/engine/ws_deque.hpp"
#include "styx/io/coalescer.hpp"
#include "styx/io/csum.hpp"
#include "styx/io/headers.hpp"
#include "styx/io/segmenter.hpp"
#include "styx/lifecycle/automaton.hpp"
#include "styx/lifecycle/schedule.hpp"
#include "styx/proto/constants.hpp"
#include "styx/rt/buffer_pool.hpp"
#include "styx/rt/mpsc_ring.hpp"
#include "styx/rt/push_result.hpp"
#include "styx/rt/seqlock.hpp"
#include "styx/rt/spsc_ring.hpp"
#include "styx/rt/timer_wheel.hpp"
#include "styx/session/allowed_ips.hpp"
#include "styx/session/cookie.hpp"
#include "styx/session/handshake.hpp"
#include "styx/session/index_table.hpp"
#include "styx/session/noise.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/random.hpp"
#include "styx/session/rcu.hpp"
#include "styx/session/sessions.hpp"

#include <linux/perf_event.h>
#include <netinet/in.h>
#include <sched.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h> // NOLINT(modernize-deprecated-headers): clock_gettime
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <barrier>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <format>
#include <fstream>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include "random_trace.hpp" // tests/lifecycle: the simulation that records step() inputs
#include "sim.hpp"

#ifndef STYX_BENCH_FLAGS
#define STYX_BENCH_FLAGS "unknown"
#endif
#ifndef STYX_BENCH_BUILD_TYPE
#define STYX_BENCH_BUILD_TYPE "unknown"
#endif

// --- allocation counting (invariant 9) -------------------------------------
//
// A replaced global operator new counts heap allocations. Not under TSan:
// its runtime defines the replaceable operators itself, so a second
// definition does not link. There the allocation column reads n/a.

// A macro because it selects whole definitions (#if), not only values.
#if defined(__SANITIZE_THREAD__)
#define STYX_BENCH_COUNT_ALLOCATIONS 0 // NOLINT(cppcoreguidelines-macro-usage)
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define STYX_BENCH_COUNT_ALLOCATIONS 0 // NOLINT(cppcoreguidelines-macro-usage)
#endif
#endif
#ifndef STYX_BENCH_COUNT_ALLOCATIONS
#define STYX_BENCH_COUNT_ALLOCATIONS 1 // NOLINT(cppcoreguidelines-macro-usage)
#endif

namespace {
std::atomic<unsigned long> g_allocations{0};
} // namespace

#if STYX_BENCH_COUNT_ALLOCATIONS
// NOLINTBEGIN(clang-analyzer-unix.MismatchedDeallocator,clang-analyzer-cplusplus.NewDelete)
// These definitions replace the global allocation functions: every new
// below takes memory from malloc and every delete returns it with free.
// The analyzer models new and delete as the built-ins and does not see the
// replacement, so a path from a library's new[] to this free looks
// mismatched to it.
namespace {
// Out of line, so GCC does not inline malloc/free into the replaced
// operators' call sites and then report new/free as mismatched
// (-Wmismatched-new-delete): the pairing is correct by construction.
[[gnu::noinline]] void* take_memory(std::size_t n)
{
    // This is operator new's own storage, so a raw owner is the point.
    // NOLINTNEXTLINE(cppcoreguidelines-no-malloc,cppcoreguidelines-owning-memory)
    return std::malloc(n);
}
[[gnu::noinline]] void release_memory(void* p) noexcept
{
    std::free(p); // NOLINT(cppcoreguidelines-no-malloc,cppcoreguidelines-owning-memory)
}
} // namespace

void* operator new(std::size_t n)
{
    g_allocations.fetch_add(1, std::memory_order_relaxed);
    if (void* p = take_memory(n == 0 ? 1 : n)) {
        return p;
    }
    std::abort();
}
void* operator new[](std::size_t n)
{
    return ::operator new(n);
}
void* operator new(std::size_t n, std::align_val_t a)
{
    g_allocations.fetch_add(1, std::memory_order_relaxed);
    auto const align = static_cast<std::size_t>(a);
    // NOLINTNEXTLINE(cppcoreguidelines-owning-memory): operator new's own storage
    if (void* p = std::aligned_alloc(align, ((n + align - 1) / align) * align)) {
        return p;
    }
    std::abort();
}
void* operator new[](std::size_t n, std::align_val_t a)
{
    return ::operator new(n, a);
}
// The nothrow forms too (the rt rings and pool allocate with them). Left to
// the library, they bypass the count, and under ASan they come from ASan's
// allocator and reach release_memory's free(): alloc-dealloc-mismatch.
void* operator new(std::size_t n, std::nothrow_t const& /*tag*/) noexcept
{
    g_allocations.fetch_add(1, std::memory_order_relaxed);
    return take_memory(n == 0 ? 1 : n);
}
void* operator new[](std::size_t n, std::nothrow_t const& tag) noexcept
{
    return ::operator new(n, tag);
}
void* operator new(std::size_t n, std::align_val_t a, std::nothrow_t const& /*tag*/) noexcept
{
    g_allocations.fetch_add(1, std::memory_order_relaxed);
    auto const align = static_cast<std::size_t>(a);
    // NOLINTNEXTLINE(cppcoreguidelines-owning-memory): operator new's own storage
    return std::aligned_alloc(align, ((n + align - 1) / align) * align);
}
void* operator new[](std::size_t n, std::align_val_t a, std::nothrow_t const& tag) noexcept
{
    return ::operator new(n, a, tag);
}
void operator delete(void* p) noexcept
{
    release_memory(p);
}
void operator delete[](void* p) noexcept
{
    release_memory(p);
}
void operator delete(void* p, std::size_t /*size*/) noexcept
{
    release_memory(p);
}
void operator delete[](void* p, std::size_t /*size*/) noexcept
{
    release_memory(p);
}
void operator delete(void* p, std::align_val_t /*align*/) noexcept
{
    release_memory(p);
}
void operator delete[](void* p, std::align_val_t /*align*/) noexcept
{
    release_memory(p);
}
void operator delete(void* p, std::size_t /*size*/, std::align_val_t /*align*/) noexcept
{
    release_memory(p);
}
void operator delete[](void* p, std::size_t /*size*/, std::align_val_t /*align*/) noexcept
{
    release_memory(p);
}
void operator delete(void* p, std::nothrow_t const& /*tag*/) noexcept
{
    release_memory(p);
}
void operator delete[](void* p, std::nothrow_t const& /*tag*/) noexcept
{
    release_memory(p);
}
void operator delete(void* p, std::align_val_t /*align*/, std::nothrow_t const& /*tag*/) noexcept
{
    release_memory(p);
}
void operator delete[](void* p, std::align_val_t /*align*/, std::nothrow_t const& /*tag*/) noexcept
{
    release_memory(p);
}
// NOLINTEND(clang-analyzer-unix.MismatchedDeallocator,clang-analyzer-cplusplus.NewDelete)
#endif

namespace {

using namespace styx;
using namespace styx::session;

// --- environment -----------------------------------------------------------

std::string read_first_line(char const* path)
{
    std::ifstream f(path);
    std::string line;
    std::getline(f, line);
    return line.empty() ? "n/a" : line;
}

std::string cpu_model()
{
    std::ifstream f("/proc/cpuinfo");
    for (std::string line; std::getline(f, line);) {
        if (line.starts_with("model name")) {
            return line.substr(line.find(':') + 2);
        }
    }
    return "n/a";
}

std::string cpufreq(int cpu, char const* file)
{
    auto const path = "/sys/devices/system/cpu/cpu" + std::to_string(cpu) + "/cpufreq/" + file;
    return read_first_line(path.c_str());
}

// --- cycle counter ---------------------------------------------------------

class Cycles {
public:
    Cycles()
    {
        perf_event_attr attr{};
        attr.type = PERF_TYPE_HARDWARE;
        attr.size = sizeof(attr);
        attr.config = PERF_COUNT_HW_CPU_CYCLES;
        attr.exclude_kernel = 1;
        attr.exclude_hv = 1;
        // perf_event_open has no libc wrapper; syscall(2) is variadic.
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg)
        fd_ = static_cast<int>(syscall(SYS_perf_event_open, &attr, 0, -1, -1, 0));
    }
    ~Cycles()
    {
        if (fd_ >= 0) {
            close(fd_);
        }
    }
    Cycles(Cycles const&) = delete;
    Cycles& operator=(Cycles const&) = delete;
    Cycles(Cycles&&) = delete;
    Cycles& operator=(Cycles&&) = delete;

    [[nodiscard]] bool available() const { return fd_ >= 0; }
    [[nodiscard]] unsigned long long read_now() const
    {
        unsigned long long v = 0;
        if (fd_ < 0 || ::read(fd_, &v, sizeof v) != static_cast<ssize_t>(sizeof v)) {
            return 0;
        }
        return v;
    }

private:
    int fd_ = -1;
};

// --- statistics ------------------------------------------------------------

struct Stat {
    double median = 0;
    double q1 = 0;
    double q3 = 0;
};

Stat stat_of(std::vector<double> v)
{
    std::ranges::sort(v);
    auto at = [&](double q) {
        double const pos = q * static_cast<double>(v.size() - 1);
        auto const lo = static_cast<usize>(pos);
        usize const hi = std::min(lo + 1, v.size() - 1);
        double const frac = pos - static_cast<double>(lo);
        return v[lo] + ((v[hi] - v[lo]) * frac);
    };
    return {.median = at(0.5), .q1 = at(0.25), .q3 = at(0.75)};
}

struct Row {
    std::string name;
    double bytes_per_op = 0; // payload bytes, for cycles per byte; 0 if n/a
    Stat ns;
    std::optional<Stat> cycles;
    unsigned long allocations = 0;
    std::string note;
};

std::vector<Row> g_rows;
// The CPUs the process could run on before main() pinned itself, in order.
// Multi-thread cases put each worker on its own CPU from this list.
std::vector<int> g_cpus;
int g_reps = 31;
bool g_quick = false;

// Runs `body` (which performs `ops` operations) `g_reps` times after one
// warm-up, recording ns and cycles per operation. `ops` and `bytes` are
// named at each call site.
template <typename Body>
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
Row measure(std::string name, usize ops, double bytes, Body const& body, Cycles const& cyc)
{
    body(); // warm-up: caches, branch predictors, lazily initialised state
    std::vector<double> ns;
    std::vector<double> cy;
    unsigned long allocs = 0;
    for (int r = 0; r < g_reps; ++r) {
        unsigned long const a0 = g_allocations.load(std::memory_order_relaxed);
        unsigned long long const c0 = cyc.read_now();
        auto const t0 = std::chrono::steady_clock::now();
        body();
        auto const t1 = std::chrono::steady_clock::now();
        unsigned long long const c1 = cyc.read_now();
        allocs += g_allocations.load(std::memory_order_relaxed) - a0;
        ns.push_back(static_cast<double>(
                         std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count()) /
                     static_cast<double>(ops));
        cy.push_back(static_cast<double>(c1 - c0) / static_cast<double>(ops));
    }
    Row row;
    row.name = std::move(name);
    row.bytes_per_op = bytes;
    row.ns = stat_of(ns);
    row.allocations = allocs;
    if (cyc.available() && std::ranges::any_of(cy, [](double c) { return c > 0; })) {
        row.cycles = stat_of(cy);
    }
    return row;
}

// --- fixtures --------------------------------------------------------------

crypto::SecretKey32 key(u8 tag)
{
    std::array<u8, 32> k{};
    k.fill(tag);
    return crypto::SecretKey32{k};
}

constexpr PeerId peer0{0};
constexpr u32 mtu = 1420;
MonoTime const now{1000 * ns_per_s};

// The value, or abort: the bench cannot run without it.
template <typename T>
T must(std::optional<T> v)
{
    if (!v) {
        std::abort();
    }
    return std::move(*v);
}

// A keypair installed by hand on two session tables: `tx` initiated (current),
// `rx` responded and is confirmed before the measurement starts.
struct Link {
    SystemRandom rng;
    IndexTable tx_idx{SessionTable::indices_needed(1), rng};
    IndexTable rx_idx{SessionTable::indices_needed(1), rng};
    std::unique_ptr<SessionTable> tx =
        SessionTable::create({.max_peers = 1, .keypair_slots = 8}, tx_idx).value();
    std::unique_ptr<SessionTable> rx =
        SessionTable::create({.max_peers = 1, .keypair_slots = 8}, rx_idx).value();

    Link()
    {
        auto const all = std::array{must(IpPrefix::parse("0.0.0.0/0"))};
        (void)rx->set_allowed_ips(peer0, all);
        u32 const it = must(tx_idx.allocate());
        u32 const ir = must(rx_idx.allocate());
        (void)tx->install(peer0,
                          Session{.send_key = key(1),
                                  .recv_key = key(2),
                                  .local_index = it,
                                  .remote_index = ir,
                                  .we_initiated = true},
                          now);
        (void)rx->install(peer0,
                          Session{.send_key = key(2),
                                  .recv_key = key(1),
                                  .local_index = ir,
                                  .remote_index = it,
                                  .we_initiated = false},
                          now);
    }
};

struct Packet {
    std::vector<u8> buf;
    TxPacket tx;
};

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): (count, payload) at every call
std::vector<Packet> make_packets(usize count, usize payload)
{
    // An IP packet length; also gives GCC 13 a bound for the buffer size
    // (without one, -O3 -Wstringop-overflow reports a fill of up to SIZE_MAX).
    if (payload > 0xFFFF) {
        std::abort();
    }
    std::vector<Packet> out(count);
    for (auto& p : out) {
        p.buf.assign(SessionTable::tx_buffer_size(payload), 0x5A);
        // An IPv4 header whose total length is the payload, from 10.0.0.1.
        auto const ip = std::span{p.buf}.subspan(proto::data_header_size);
        ip[0] = 0x45;
        ip[1] = 0;
        ip[2] = static_cast<u8>(payload >> 8U);
        ip[3] = static_cast<u8>(payload);
        ip[12] = 10;
        ip[13] = 0;
        ip[14] = 0;
        ip[15] = 1;
        p.tx = TxPacket{.buffer = p.buf, .inner_len = static_cast<u32>(payload)};
    }
    return out;
}

// --- cases -----------------------------------------------------------------

void bench_rx(Cycles const& cyc)
{
    for (usize const payload : {usize{64}, usize{512}, usize{1420}}) {
        Link l;
        usize const n = g_quick ? 16 : 256;
        auto pkts = make_packets(n, payload);
        std::vector<TxPacket> batch;
        batch.reserve(n);
        RcuReadLock const lock;
        // Confirm the receiver's keypair (next → current) outside the timing.
        auto confirm = make_packets(1, 0);
        (void)l.tx->encrypt(peer0, std::span{&confirm[0].tx, 1}, mtu, now);
        if (auto r = l.rx->decrypt(std::span{confirm[0].buf}.first(confirm[0].tx.wire_len), now)) {
            (void)l.rx->commit(*r, now);
        }
        unsigned long delivered = 0;
        auto refill = [&] {
            batch.clear();
            for (auto& p : pkts) {
                p.tx.inner_len = static_cast<u32>(payload);
                batch.push_back(p.tx);
            }
            (void)l.tx->encrypt(peer0, batch, mtu, now);
        };
        // The packets must be fresh each repetition (decryption is in place,
        // and the replay window rejects repeats), so encryption happens in an
        // untimed refill; the timed body is decrypt + commit only.
        std::vector<double> ns;
        std::vector<double> cy;
        unsigned long allocs = 0;
        for (int r = -1; r < g_reps; ++r) {
            refill();
            unsigned long const a0 = g_allocations.load(std::memory_order_relaxed);
            unsigned long long const c0 = cyc.read_now();
            auto const t0 = std::chrono::steady_clock::now();
            for (usize i = 0; i < n; ++i) {
                auto rx = l.rx->decrypt(std::span{pkts[i].buf}.first(batch[i].wire_len), now);
                if (rx) {
                    delivered += l.rx->commit(*rx, now).kind == CommitKind::deliver ? 1 : 0;
                }
            }
            auto const t1 = std::chrono::steady_clock::now();
            unsigned long long const c1 = cyc.read_now();
            if (r < 0) {
                continue; // warm-up
            }
            allocs += g_allocations.load(std::memory_order_relaxed) - a0;
            ns.push_back(
                static_cast<double>(
                    std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count()) /
                static_cast<double>(n));
            cy.push_back(static_cast<double>(c1 - c0) / static_cast<double>(n));
        }
        Row row;
        row.name = "rx/" + std::to_string(payload);
        row.bytes_per_op = static_cast<double>(payload);
        row.ns = stat_of(ns);
        row.allocations = allocs;
        if (cyc.available() && std::ranges::any_of(cy, [](double c) { return c > 0; })) {
            row.cycles = stat_of(cy);
        }
        if (delivered != static_cast<unsigned long>(n) * static_cast<unsigned long>(g_reps + 1)) {
            row.note = "NOT ALL DELIVERED";
        }
        g_rows.push_back(std::move(row));
    }
}

// The AEAD alone (HACL*'s EverCrypt dispatch, in place), at the rx payload
// sizes: the floor under rx/ and tx/. The difference is Styx's per-packet
// overhead (header, index lookup, replay checks, padding, inner parse).
void bench_aead(Cycles const& cyc)
{
    auto const k = key(9);
    for (usize const n : {usize{64}, usize{512}, usize{1420}}) {
        std::vector<u8> data(n, 0x5A);
        std::array<u8, crypto::aead_tag_size> tag{};
        usize const rounds = g_quick ? 4 : 4096;
        u64 counter = 0;
        g_rows.push_back(measure(
            "aead/" + std::to_string(n), rounds, static_cast<double>(n),
            [&] {
                for (usize r = 0; r < rounds; ++r) {
                    crypto::aead_encrypt(k, counter++, {}, data, tag);
                }
            },
            cyc));
    }
}

// Feature 4 §15: the checksum kernels on L1-resident data.
void bench_io_csum(Cycles const& cyc)
{
    std::vector<io::CsumKernels> kernels{io::csum_scalar()};
    if (io::csum_avx2().partial != nullptr) {
        kernels.push_back(io::csum_avx2());
    }
    for (auto const& k : kernels) {
        for (usize const n : {usize{64}, usize{1400}, usize{65535}}) {
            std::vector<u8> src(n, 0x5A);
            std::vector<u8> dst(n, 0);
            usize rounds = n > 4096 ? 256 : 4096;
            if (g_quick) {
                rounds = 4;
            }
            io::CsumPartial sink = 0;
            g_rows.push_back(measure(
                std::format("io/csum/{}/{}", k.name, n), rounds, static_cast<double>(n),
                [&] {
                    for (usize r = 0; r < rounds; ++r) {
                        sink = k.partial(src, sink);
                    }
                    asm volatile("" : : "r"(sink) : "memory");
                },
                cyc));
            g_rows.push_back(measure(
                std::format("io/copy_csum/{}/{}", k.name, n), rounds, static_cast<double>(n),
                [&] {
                    for (usize r = 0; r < rounds; ++r) {
                        sink = k.copy(dst, src, sink);
                    }
                    asm volatile("" : : "r"(sink) : "memory");
                },
                cyc));
        }
    }
}

// A TCP/IPv4 super-packet as the TUN hands it over: `segments` full
// segments of `mss` bytes, NEEDS_CSUM, pseudo-header sum in the field.
std::vector<u8> tcp4_super_packet(usize segments, usize mss)
{
    usize const total = 40 + (segments * mss);
    std::vector<u8> p(total, 0x5A);
    std::array<u8, 40> const h{0x45,
                               0,
                               static_cast<u8>(total >> 8U),
                               static_cast<u8>(total),
                               0x12,
                               0x34,
                               0x40,
                               0,
                               64,
                               6,
                               0,
                               0,
                               10,
                               0,
                               0,
                               1,
                               10,
                               0,
                               0,
                               2,
                               0x9C,
                               0x40,
                               0x01,
                               0xBB,
                               0,
                               0,
                               0,
                               1,
                               1,
                               2,
                               3,
                               4,
                               0x50,
                               0x10,
                               0xFF,
                               0xFF,
                               0,
                               0,
                               0,
                               0};
    std::ranges::copy(h, p.begin());
    return p;
}

// Feature 4 §15: the segmenter and the coalescer per segment, on a 64 KiB
// TCP super-packet (MSS 1,380, 47 segments).
void bench_io_segment_coalesce(Cycles const& cyc)
{
    constexpr usize segments = 47;
    constexpr usize mss = 1380;
    std::vector<u8> const packet = tcp4_super_packet(segments, mss);
    io::VnetHdr const vh{.flags = io::vnet::needs_csum,
                         .gso_type = io::vnet::gso_tcpv4,
                         .hdr_len = 40,
                         .gso_size = mss,
                         .csum_start = 20,
                         .csum_offset = io::vnet::csum_offset_tcp};
    auto const sp = io::plan_segments(vh, packet);
    if (!sp || sp->count != segments) {
        (void)std::fputs("bench: the super-packet fixture does not plan\n", stderr);
        return;
    }
    io::SegmentLayout const layout{};
    std::vector<u8> out(segments * (32 + 1424));
    std::array<io::Segment, segments> segs{};
    io::CsumKernels const none{
        .partial = [](std::span<u8 const>, io::CsumPartial s) noexcept { return s; },
        .copy = [](std::span<u8>, std::span<u8 const>, io::CsumPartial s) noexcept { return s; },
        .name = "none"};
    std::vector<io::CsumKernels> kernels{none, io::csum_scalar()};
    if (io::csum_avx2().partial != nullptr) {
        kernels.push_back(io::csum_avx2());
    }
    usize const rounds = g_quick ? 2 : 512;
    for (auto const& k : kernels) {
        g_rows.push_back(measure(
            std::format("io/segment/tcp4_64k/{}", k.name), rounds * segments, double{mss},
            [&] {
                for (usize r = 0; r < rounds; ++r) {
                    auto const n = io::segment(k, vh, *sp, packet, layout, 0, out, segs);
                    asm volatile("" : : "r"(n.has_value()) : "memory");
                }
            },
            cyc));
    }

    // The coalescer: offer and flush; each round restores the rewritten head.
    std::vector<std::vector<u8>> pkts;
    pkts.reserve(segments);
    for (usize i = 0; i < segments; ++i) {
        auto const s = std::span<u8 const>(out).subspan(segs.at(i).offset + layout.head_room,
                                                        segs.at(i).inner_len);
        pkts.emplace_back(s.begin(), s.end());
    }
    std::vector<io::InnerHeaders> hs;
    hs.reserve(pkts.size());
    for (auto const& p : pkts) {
        auto const h = io::parse_inner(p);
        if (!h) {
            (void)std::fputs("bench: a segment does not parse\n", stderr);
            return;
        }
        hs.push_back(*h);
    }
    std::array<u8, 40> const head0 = [&] {
        std::array<u8, 40> a{};
        std::ranges::copy(std::span(pkts[0]).first(40), a.begin());
        return a;
    }();
    struct NullSink final : io::CoalescerSink {
        usize writes = 0;
        void write(io::VnetHdr const& /*vh*/,
                   std::span<std::span<u8 const> const> /*pieces*/) noexcept override
        {
            ++writes;
        }
    } sink;
    io::Coalescer co(io::CoalescerConfig{});
    g_rows.push_back(measure(
        "io/coalesce/tcp4_47", rounds * segments, double{mss},
        [&] {
            for (usize r = 0; r < rounds; ++r) {
                std::ranges::copy(head0, pkts[0].begin());
                for (usize i = 0; i < segments; ++i) {
                    co.offer(pkts[i], hs[i], sink);
                }
                co.flush(sink);
            }
            asm volatile("" : : "r"(sink.writes) : "memory");
        },
        cyc));
    // The receive path's inner parse: in full per packet, and once per run (0057).
    g_rows.push_back(measure(
        "io/parse_inner/tcp4_47", rounds * segments, double{mss},
        [&] {
            usize ok = 0;
            for (usize r = 0; r < rounds; ++r) {
                for (usize i = 0; i < segments; ++i) {
                    ok += io::parse_inner(pkts[i]).has_value() ? 1U : 0U;
                }
            }
            asm volatile("" : : "r"(ok) : "memory");
        },
        cyc));
    io::InnerRun const run = io::run_of(pkts[0], hs[0]);
    g_rows.push_back(measure(
        "io/parse_in_run/tcp4_47", rounds * segments, double{mss},
        [&] {
            usize ok = 0;
            for (usize r = 0; r < rounds; ++r) {
                for (usize i = 0; i < segments; ++i) {
                    ok += io::parse_in_run(pkts[i], run).has_value() ? 1U : 0U;
                }
            }
            asm volatile("" : : "r"(ok) : "memory");
        },
        cyc));
}

void bench_tx(Cycles const& cyc)
{
    for (usize const n : {usize{1}, usize{8}, usize{64}}) {
        Link l;
        auto pkts = make_packets(n, 1420);
        std::vector<TxPacket> batch;
        batch.reserve(pkts.size());
        for (auto& p : pkts) {
            batch.push_back(p.tx);
        }
        usize const rounds = g_quick ? 4 : (4096 / n);
        RcuReadLock const lock;
        bool ok = true;
        auto row = measure(
            "tx/batch" + std::to_string(n), rounds * n, 1420.0,
            [&] {
                for (usize r = 0; r < rounds; ++r) {
                    for (auto& b : batch) {
                        b.inner_len = 1420;
                    }
                    ok = ok && l.tx->encrypt(peer0, batch, mtu, now).status == SendStatus::ok;
                }
            },
            cyc);
        if (!ok) {
            row.note = "SEND FAILED";
        }
        g_rows.push_back(std::move(row));
    }
}

// T threads share one keypair. Each thread encrypts `rounds` batches of N;
// the row reports wall time per packet per thread (so a perfectly scaling
// result equals the single-thread cost) and aggregate packets per second.
void bench_tx_mt()
{
    for (unsigned const threads : {1U, 2U, 4U, 8U}) {
        if (threads > g_cpus.size()) {
            continue;
        }
        for (usize const n : {usize{1}, usize{64}}) {
            Link l;
            usize const rounds = g_quick ? 8 : (8192 / n);
            std::vector<double> ns;
            unsigned long allocs = 0;
            for (int r = -1; r < g_reps; ++r) {
                std::barrier sync(static_cast<std::ptrdiff_t>(threads) + 1);
                std::vector<std::thread> ts;
                ts.reserve(threads);
                std::vector<std::vector<Packet>> bufs;
                bufs.reserve(threads);
                for (unsigned t = 0; t < threads; ++t) {
                    bufs.push_back(make_packets(n, 1420));
                }
                unsigned long const a0 = g_allocations.load(std::memory_order_relaxed);
                for (unsigned t = 0; t < threads; ++t) {
                    ts.emplace_back([&, t] {
                        cpu_set_t one;
                        CPU_ZERO(&one);
                        CPU_SET(g_cpus[t], &one);
                        (void)sched_setaffinity(0, sizeof one, &one);
                        RcuThread const rcu;
                        std::array<TxPacket, 64> batch{};
                        for (usize i = 0; i < n; ++i) {
                            batch.at(i) = bufs[t][i].tx;
                        }
                        sync.arrive_and_wait();
                        RcuReadLock const lock;
                        for (usize k = 0; k < rounds; ++k) {
                            (void)l.tx->encrypt(peer0, std::span{batch}.first(n), mtu, now);
                        }
                    });
                }
                auto const t0 = std::chrono::steady_clock::now();
                sync.arrive_and_wait();
                for (auto& t : ts) {
                    t.join();
                }
                auto const t1 = std::chrono::steady_clock::now();
                if (r < 0) {
                    continue;
                }
                // Thread creation allocates; the encrypt loops must not.
                // Counted here only across the timed region's joins, so this
                // includes the std::thread bookkeeping: reported, not asserted.
                allocs += g_allocations.load(std::memory_order_relaxed) - a0;
                ns.push_back(
                    static_cast<double>(
                        std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count()) /
                    static_cast<double>(rounds * n));
            }
            Row row;
            row.name = "tx-mt/" + std::to_string(threads) + "x" + std::to_string(n);
            row.bytes_per_op = 1420.0;
            row.ns = stat_of(ns);
            row.allocations = allocs;
            // ns per packet per thread → aggregate packets per second.
            double const mpps = 1e3 * threads / std::max(row.ns.median, 1e-9);
            row.note = std::format(
                "wall ns per packet per thread; {:.2f} Mpps total; allocs: thread start", mpps);
            g_rows.push_back(std::move(row));
        }
    }
}

std::array<u8, 32> priv(u8 tag)
{
    std::array<u8, 32> k{};
    k.fill(tag);
    k[0] = 0x40;
    return k;
}

void bench_handshake(Cycles const& cyc)
{
    SystemRandom rng;
    usize const n = g_quick ? 4 : 200;
    IndexTable ini_idx{1024, rng};
    IndexTable rsp_idx{1024, rng};
    // Every handshake retires the previous keypair; reclamation runs between
    // repetitions, so the slab needs room for one repetition's worth.
    auto ini_s = SessionTable::create({.max_peers = 1, .keypair_slots = n + 16}, ini_idx).value();
    auto rsp_s = SessionTable::create({.max_peers = 1, .keypair_slots = n + 16}, rsp_idx).value();
    HandshakeEngine ini =
        HandshakeEngine::create(StaticIdentity::from_private(priv(1)), {}, rng, ini_idx, *ini_s)
            .value();
    HandshakeEngine rsp =
        HandshakeEngine::create(StaticIdentity::from_private(priv(2)), {}, rng, rsp_idx, *rsp_s)
            .value();
    PeerId const to_rsp = ini.add_peer(rsp.public_key(), std::array<u8, 32>{}).value();
    (void)rsp.add_peer(ini.public_key(), std::array<u8, 32>{}).value();
    auto const src = SourceAddress::v4({192, 0, 2, 1}, 51820);
    WallTime const wall{.unix_seconds = 1'800'000'000, .nanoseconds = 0};
    MonoTime t = now;
    bool ok = true;
    double responder_ns = 0;
    usize responder_count = 0;

    std::vector<double> ns;
    std::vector<double> cy;
    unsigned long allocs = 0;
    for (int r = -1; r < g_reps; ++r) {
        unsigned long const a0 = g_allocations.load(std::memory_order_relaxed);
        unsigned long long const c0 = cyc.read_now();
        auto const t0 = std::chrono::steady_clock::now();
        for (usize i = 0; i < n; ++i) {
            t = t + (21 * ns_per_ms); // past the 20 ms flood rule
            auto const m1 = ini.create_initiation(to_rsp, t, wall);
            auto const r0 = std::chrono::steady_clock::now();
            auto const out = rsp.on_initiation(*m1, src, false, t);
            auto const r1 = std::chrono::steady_clock::now();
            auto const done = ini.on_response(out.response, src, false, t);
            ok = ok && out.kind == Outcome::Kind::send_response &&
                 done.kind == Outcome::Kind::session_established;
            if (r >= 0) {
                responder_ns += static_cast<double>(
                    std::chrono::duration_cast<std::chrono::nanoseconds>(r1 - r0).count());
                ++responder_count;
            }
        }
        auto const t1 = std::chrono::steady_clock::now();
        unsigned long long const c1 = cyc.read_now();
        if (r >= 0) {
            allocs += g_allocations.load(std::memory_order_relaxed) - a0;
            ns.push_back(
                static_cast<double>(
                    std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count()) /
                static_cast<double>(n));
            cy.push_back(static_cast<double>(c1 - c0) / static_cast<double>(n));
        }
        ini_s->wait_until_reclaimed(); // untimed: free the retired keypairs
        rsp_s->wait_until_reclaimed();
    }
    Row row;
    row.name = "handshake/full";
    row.ns = stat_of(ns);
    row.allocations = allocs;
    if (cyc.available() && std::ranges::any_of(cy, [](double c) { return c > 0; })) {
        row.cycles = stat_of(cy);
    }
    double const mean_rsp = responder_ns / static_cast<double>(std::max<usize>(responder_count, 1));
    row.note = std::to_string(static_cast<long long>(1e9 / row.ns.median)) +
               " handshakes/s/core both sides; responder on_initiation mean " +
               std::to_string(static_cast<long long>(mean_rsp)) + " ns (" +
               std::to_string(static_cast<long long>(1e9 / mean_rsp)) + "/s)";
    if (!ok) {
        row.note += "; A HANDSHAKE FAILED";
    }
    g_rows.push_back(std::move(row));
}

// --- feature 2 runtime primitives (§14) -------------------------------------

// A HandshakeJob-sized element (§2: 256 bytes), for the MPSC cases.
// Feature 5 M1: the pipeline structures on one thread, all lines in L1: the
// floor under a hand-off. Contended numbers come with the pipeline (M2).
void bench_engine_pipeline(Cycles const& cyc)
{
    constexpr usize ops = 4096;
    auto dq = must(engine::WsDeque<u32>::create(64));
    g_rows.push_back(measure(
        "engine/deque-push-take", ops, 0,
        [&] {
            u32 v = 0;
            for (usize i = 0; i < ops; ++i) {
                (void)dq.push(static_cast<u32>(i));
                v += dq.take().value_or(0);
            }
            asm volatile("" : : "r"(v) : "memory");
        },
        cyc));
    g_rows.back().note = "owner push + take (seq_cst store)";
    g_rows.push_back(measure(
        "engine/deque-push-steal", ops, 0,
        [&] {
            u32 v = 0;
            for (usize i = 0; i < ops; ++i) {
                u32 out = 0;
                (void)dq.push(static_cast<u32>(i));
                (void)dq.steal(out);
                v += out;
            }
            asm volatile("" : : "r"(v) : "memory");
        },
        cyc));
    g_rows.back().note = "push + uncontended steal (CAS)";
    // 16 jobs over 4 peers: open, complete, retire; per job.
    engine::InflightTable<u64> table;
    constexpr usize slots = engine::InflightTable<u64>::capacity;
    std::array<engine::InflightTable<u64>::SlotId, slots> ids{};
    g_rows.push_back(measure(
        "engine/inflight-open-retire", ops, 0,
        [&] {
            u64 sum = 0;
            for (usize r = 0; r < ops / slots; ++r) {
                for (usize i = 0; i < slots; ++i) {
                    ids.at(i) = must(table.open(static_cast<u32>(i % 4), u64{i}));
                }
                for (usize i = slots; i > 0; --i) {
                    table.complete(ids.at(i - 1));
                }
                (void)table.retire([&](auto, u64 job) { sum += job; });
            }
            asm volatile("" : : "r"(sum) : "memory");
        },
        cyc));
    g_rows.back().note = std::format("open + complete + retire, {} slots, 4 peers", slots);
}

struct alignas(64) Job256 {
    std::array<u8, 256> bytes;
};

// SPSC push then pop on one thread: the uncontended cost of one hand-off,
// all lines in L1. Target < 20 ns (§14).
void bench_rt_spsc(Cycles const& cyc)
{
    constexpr usize ops = 4096;
    auto ring = must(rt::SpscRing<u64>::create(1024));
    g_rows.push_back(measure(
        "rt/spsc", ops, 0,
        [&] {
            u64 v = 0;
            for (usize i = 0; i < ops; ++i) {
                (void)ring.try_push(i);
                (void)ring.try_pop(v);
            }
            asm volatile("" : : "r"(v) : "memory");
        },
        cyc));
    g_rows.back().note = "push + pop, release store";
    g_rows.push_back(measure(
        "rt/spsc-notify", ops, 0,
        [&] {
            u64 v = 0;
            for (usize i = 0; i < ops; ++i) {
                (void)ring.try_push_notify(i);
                (void)ring.try_pop(v);
            }
            asm volatile("" : : "r"(v) : "memory");
        },
        cyc));
    g_rows.back().note = "push_notify (seq_cst store + load) + pop";
}

// MPSC push + pop of a 256-byte job on one thread: the floor under the
// contended case.
void bench_rt_mpsc(Cycles const& cyc)
{
    constexpr usize ops = 4096;
    auto ring = must(rt::MpscRing<Job256>::create(4096));
    Job256 job{};
    g_rows.push_back(measure(
        "rt/mpsc-256B", ops, 256,
        [&] {
            Job256 out{};
            for (usize i = 0; i < ops; ++i) {
                (void)ring.try_push_notify(job);
                (void)ring.try_pop(out);
            }
            asm volatile("" : : "r"(&out) : "memory");
        },
        cyc));
    g_rows.back().note = "push_notify + pop, one thread";
}

// Pool alloc + free, local, in batches of 32 (a worker's receive batch):
// per buffer. Target < 10 ns (§14). Built with this preset's checks: the
// release preset has none.
void bench_rt_pool(Cycles const& cyc)
{
    constexpr usize batch = 32;
    constexpr usize rounds = 128;
    auto pool = rt::BufferPool::create(0, rt::PoolConfig{});
    if (!pool) {
        std::abort();
    }
    std::array<rt::BufId, batch> ids{};
    g_rows.push_back(measure(
        "rt/pool", batch * rounds, 0,
        [&] {
            for (usize r = 0; r < rounds; ++r) {
                for (auto& id : ids) {
                    id = must(pool->alloc(rt::SizeClass::small));
                }
                for (auto const& id : ids) {
                    pool->free(id);
                }
            }
        },
        cyc));
    g_rows.back().note = std::format("alloc + free, batches of {}, Small; checks {}", batch,
                                     STYX_POOL_CHECKS != 0 ? "on" : "off");
}

// Endpoint seqlock, uncontended: one store, one load (§7).
void bench_rt_seqlock(Cycles const& cyc)
{
    constexpr usize ops = 4096;
    sockaddr_in6 a{};
    a.sin6_family = AF_INET6;
    rt::SeqLock<sockaddr_in6> lock(a);
    g_rows.push_back(measure(
        "rt/seqlock-load", ops, 0,
        [&] {
            for (usize i = 0; i < ops; ++i) {
                sockaddr_in6 const v = lock.load();
                asm volatile("" : : "r"(&v) : "memory");
            }
        },
        cyc));
    g_rows.push_back(measure(
        "rt/seqlock-store", ops, 0,
        [&] {
            for (usize i = 0; i < ops; ++i) {
                a.sin6_port = static_cast<u16>(i);
                lock.store(a);
            }
        },
        cyc));
}

// Check K2 (decision 0021): a CLOCK_BOOTTIME read through the vDSO, with
// CLOCK_MONOTONIC beside it. Workers read the clock once per wakeup.
void bench_rt_clock(Cycles const& cyc)
{
    constexpr usize ops = 4096;
    // Tidy attributes these to <linux/time.h>, which clashes with <time.h>.
    // NOLINTBEGIN(misc-include-cleaner)
    for (auto const& clock : {std::pair{"rt/clock-boottime", CLOCK_BOOTTIME},
                              std::pair{"rt/clock-monotonic", CLOCK_MONOTONIC}}) {
        clockid_t const id = clock.second;
        // NOLINTEND(misc-include-cleaner)
        g_rows.push_back(measure(
            clock.first, ops, 0,
            [&] {
                for (usize i = 0; i < ops; ++i) {
                    timespec ts{};
                    (void)::clock_gettime(id, &ts);
                    asm volatile("" : : "r"(&ts) : "memory");
                }
            },
            cyc));
    }
}

// The timer wheel's start and cancel (§14: < 50 ns each). 4,096 timers with
// deadlines spread from now to 2 hours ahead, so all levels in use are hit.
//   rt/timer-start-cancel  ns per start + cancel pair of an unarmed timer;
//   rt/timer-restart       ns per start of an armed timer (it moves).
void bench_rt_timer(Cycles const& cyc)
{
    constexpr usize n = 4096;
    constexpr i64 span = i64{2} * 3600 * ns_per_s;
    MonoTime const start{ns_per_s};
    rt::TimerWheel wheel(start);
    auto const nothing = [](void* /*ctx*/, MonoTime /*at*/) noexcept {
    };
    std::vector<std::unique_ptr<rt::Timer>> timers;
    std::vector<MonoTime> first(n);
    std::vector<MonoTime> second(n);
    u64 x = 0x9E3779B97F4A7C15ULL;
    auto const next = [&] { // xorshift64: deterministic deadlines
        x ^= x << 13U;
        x ^= x >> 7U;
        x ^= x << 17U;
        return static_cast<i64>(x % static_cast<u64>(span));
    };
    timers.reserve(n);
    for (usize i = 0; i < n; ++i) {
        timers.push_back(std::make_unique<rt::Timer>(nothing, nullptr));
        first[i] = start + next();
        second[i] = start + next();
    }
    g_rows.push_back(measure(
        "rt/timer-start-cancel", n, 0,
        [&] {
            for (usize i = 0; i < n; ++i) {
                wheel.start(*timers[i], first[i]);
                wheel.cancel(*timers[i]);
            }
        },
        cyc));
    for (usize i = 0; i < n; ++i) {
        wheel.start(*timers[i], first[i]);
    }
    bool flip = false;
    g_rows.push_back(measure(
        "rt/timer-restart", n, 0,
        [&] {
            std::vector<MonoTime> const& to = flip ? first : second;
            flip = !flip;
            for (usize i = 0; i < n; ++i) {
                wheel.start(*timers[i], to[i]);
            }
        },
        cyc));
    for (auto& t : timers) {
        wheel.cancel(*t);
    }
}

// Pins the calling thread to one CPU (best effort).
// --- feature 3: the lifecycle automaton (§14: step() < 200 ns median) ----

// step() over the inputs of 200 randomized traces, recorded beforehand with
// the state each step started from. Each call copies that state (128
// bytes) first, which the figure includes. Then the commonest input alone:
// a deadline in Established that finds nothing due.
void bench_lifecycle_step(Cycles const& cyc)
{
    using lifecycle::testing::Sim;
    std::vector<Sim::StepRecord> recs;
    for (u64 seed = 1; seed <= 200; ++seed) {
        Sim sim = lifecycle::testing::random_sim(seed);
        sim.capture_to(&recs);
        lifecycle::testing::drive_random(sim, seed);
    }
    usize const ops = recs.size();
    u64 sink = 0;
    g_rows.push_back(measure(
        "lifecycle/step-mix", ops, 0,
        [&] {
            for (Sim::StepRecord const& r : recs) {
                lifecycle::State s = r.state;
                lifecycle::Entropy e = r.entropy;
                lifecycle::StepResult const out = lifecycle::step(s, r.in, r.now, r.observed, e);
                sink += out.actions.size();
                asm volatile("" : : "r"(&s) : "memory");
            }
        },
        cyc));
    g_rows.back().note = std::format("{} recorded steps of 200 traces", ops);

    std::vector<Sim::StepRecord> quiet;
    for (Sim::StepRecord const& r : recs) {
        if (r.in.kind == lifecycle::InputKind::deadline &&
            r.state.phase == lifecycle::Phase::established && quiet.size() < 4096) {
            quiet.push_back(r);
        }
    }
    if (!quiet.empty()) {
        g_rows.push_back(measure(
            "lifecycle/step-deadline", quiet.size(), 0,
            [&] {
                for (Sim::StepRecord const& r : quiet) {
                    lifecycle::State s = r.state;
                    lifecycle::Entropy e = r.entropy;
                    lifecycle::StepResult const out =
                        lifecycle::step(s, r.in, r.now, r.observed, e);
                    sink += out.actions.size();
                    asm volatile("" : : "r"(&s) : "memory");
                }
            },
            cyc));
        g_rows.back().note = "Deadline in Established";
    }
    asm volatile("" : : "r"(sink));
}

void pin_to(int cpu)
{
    cpu_set_t one;
    CPU_ZERO(&one);
    CPU_SET(cpu, &one);
    (void)sched_setaffinity(0, sizeof one, &one);
}

// One repetition of P producers on their own cores pushing `per` jobs each,
// with push_notify, into one MPSC ring large enough never to fill, while
// the calling thread (the consumer's core) pops concurrently.
//
// gap_ns == 0: the producers push back to back. Each times its whole push
// loop, so `per_push` is the cost of a push under P-way contention on the
// enqueue index and the cell lines (a saturated ring would measure the
// consumer's drain rate instead). `aggregate` is the wall time from the
// first producer's start to the last one's end over all P * per pushes:
// the ring's throughput, which §14 targets.
//
// gap_ns > 0: before each push a producer spins until gap_ns after its
// previous push ended, standing in for a worker's receive processing
// between handshake messages. Each push is timed alone with two clock
// reads, and the cost of a clock-read pair, measured by the same thread
// just before, is subtracted. `aggregate` is not meaningful then.
struct MpscRep {
    double per_push = 0;  // mean over producers, ns
    double aggregate = 0; // ns per push, all producers together
};

MpscRep mpsc_rep(rt::MpscRing<Job256>& ring, unsigned producers, usize per,
                 std::chrono::nanoseconds gap)
{
    using clock = std::chrono::steady_clock;
    struct Times {
        clock::time_point t0;
        clock::time_point t1;
        double per_push = 0;
    };
    std::barrier sync(static_cast<std::ptrdiff_t>(producers) + 1);
    std::vector<Times> times(producers);
    std::vector<std::thread> ts;
    ts.reserve(producers);
    for (unsigned t = 0; t < producers; ++t) {
        ts.emplace_back([&, t] {
            pin_to(g_cpus[t + 1]);
            Job256 job{};
            job.bytes.fill(static_cast<u8>(t));
            Times& me = times[t];
            auto push = [&] {
                if (ring.try_push_notify(job) == rt::PushResult::full) {
                    std::abort(); // sized so this cannot happen
                }
            };
            if (gap.count() == 0) {
                sync.arrive_and_wait();
                me.t0 = clock::now();
                for (usize i = 0; i < per; ++i) {
                    push();
                }
                me.t1 = clock::now();
                me.per_push =
                    static_cast<double>((me.t1 - me.t0).count()) / static_cast<double>(per);
                return;
            }
            // The clock-read pair's own cost on this thread, to subtract.
            clock::duration pair{};
            for (usize i = 0; i < per; ++i) {
                auto const a = clock::now();
                auto const b = clock::now();
                pair += b - a;
            }
            sync.arrive_and_wait();
            clock::duration in_push{};
            me.t0 = clock::now();
            auto next = me.t0;
            for (usize i = 0; i < per; ++i) {
                while (clock::now() < next) {
                }
                auto const a = clock::now();
                push();
                auto const b = clock::now();
                in_push += b - a;
                next = b + gap;
            }
            me.t1 = clock::now();
            me.per_push = static_cast<double>((in_push - pair).count()) / static_cast<double>(per);
        });
    }
    Job256 out{};
    usize got = 0;
    sync.arrive_and_wait();
    while (got < per * producers) {
        got += ring.try_pop(out) ? 1 : 0;
    }
    for (auto& t : ts) {
        t.join();
    }
    MpscRep rep;
    auto first = times[0].t0;
    auto last = times[0].t1;
    for (Times const& t : times) {
        rep.per_push += t.per_push / producers;
        first = std::min(first, t.t0);
        last = std::max(last, t.t1);
    }
    rep.aggregate =
        static_cast<double>((last - first).count()) / static_cast<double>(per * producers);
    return rep;
}

// The handshake ring (§2) under P producers. Rows:
//   rt/mpsc-push-Pp  back to back, ns per push as each producer sees it;
//   rt/mpsc-agg-Pp   back to back, ns per push for all producers together,
//                    the §14 target (< 100 ns at P = 4);
//   rt/mpsc-gapG-Pp  P = 1 or 4 producers, G ns between a producer's pushes.
// Median and IQR over repetitions.
void bench_rt_mpsc_mt()
{
    constexpr usize capacity = 4096; // §2: the handshake ring
    static_assert(std::chrono::steady_clock::period::num == 1 &&
                      std::chrono::steady_clock::period::den == 1'000'000'000,
                  "the ns arithmetic below assumes a nanosecond steady_clock");
    auto run = [&](unsigned producers, std::chrono::nanoseconds gap) {
        usize const per = capacity / producers;
        auto ring = must(rt::MpscRing<Job256>::create(capacity));
        std::vector<double> push;
        std::vector<double> agg;
        for (int r = -1; r < g_reps * 4; ++r) {
            MpscRep const rep = mpsc_rep(ring, producers, per, gap);
            if (r >= 0) {
                push.push_back(rep.per_push);
                agg.push_back(rep.aggregate);
            }
        }
        return std::pair{stat_of(std::move(push)), stat_of(std::move(agg))};
    };
    for (unsigned const producers : {1U, 2U, 4U}) {
        if (producers + 1 > g_cpus.size()) {
            continue;
        }
        auto const [push, agg] = run(producers, std::chrono::nanoseconds{0});
        Row row;
        row.name = std::format("rt/mpsc-push-{}p", producers);
        row.bytes_per_op = 256;
        row.ns = push;
        row.note = std::format("ns per push, timed by each producer; {} pushes each back to "
                               "back, consumer draining",
                               capacity / producers);
        g_rows.push_back(row);
        row.name = std::format("rt/mpsc-agg-{}p", producers);
        row.ns = agg;
        row.note = std::format("ns per push, all {} producers together (wall time / {} pushes)",
                               producers, capacity);
        g_rows.push_back(std::move(row));
    }
    // One producer as well: a push that finds its lines cold, without
    // contention, so the 4p rows can be told apart from it.
    for (unsigned const producers : {1U, 4U}) {
        if (producers + 1 > g_cpus.size()) {
            continue;
        }
        for (long const gap : {500L, 1000L, 2000L}) {
            auto const [push, agg] = run(producers, std::chrono::nanoseconds{gap});
            (void)agg;
            Row row;
            row.name = std::format("rt/mpsc-gap{}-{}p", gap, producers);
            row.bytes_per_op = 256;
            row.ns = push;
            row.note = std::format("ns per push, each timed alone, clock-pair cost subtracted; "
                                   "{} ns between a producer's pushes",
                                   gap);
            g_rows.push_back(std::move(row));
        }
    }
}

// The floor under any "one CAS per push" ring: P threads on their own
// cores increment one shared counter back to back, with a
// compare_exchange_weak loop (rt/cas-floor-Pp, what MpscRing's claim does
// without the cell and the copy) or with fetch_add (rt/fadd-floor-Pp, for
// comparison). Each thread times its own loop; reported: the mean over
// threads of ns per increment, median and IQR over repetitions.
void bench_rt_shared_counter_mt()
{
    constexpr usize per = 4096;
    for (bool const cas : {true, false}) {
        for (unsigned const threads : {1U, 4U}) {
            if (threads + 1 > g_cpus.size()) {
                continue;
            }
            struct alignas(64) Counter {
                std::atomic<usize> v{0};
            };
            Counter counter;
            std::vector<double> ns;
            for (int r = -1; r < g_reps * 4; ++r) {
                std::barrier sync(static_cast<std::ptrdiff_t>(threads));
                std::vector<double> mine(threads, 0.0);
                std::vector<std::thread> ts;
                ts.reserve(threads);
                for (unsigned t = 0; t < threads; ++t) {
                    ts.emplace_back([&, t] {
                        pin_to(g_cpus[t + 1]);
                        sync.arrive_and_wait();
                        auto const t0 = std::chrono::steady_clock::now();
                        for (usize i = 0; i < per; ++i) {
                            if (cas) {
                                usize cur = counter.v.load(std::memory_order_relaxed);
                                while (!counter.v.compare_exchange_weak(
                                    cur, cur + 1, std::memory_order_relaxed)) {
                                }
                            } else {
                                counter.v.fetch_add(1, std::memory_order_relaxed);
                            }
                        }
                        auto const t1 = std::chrono::steady_clock::now();
                        mine[t] = static_cast<double>(
                                      std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0)
                                          .count()) /
                                  static_cast<double>(per);
                    });
                }
                for (auto& t : ts) {
                    t.join();
                }
                if (r >= 0) {
                    double sum = 0;
                    for (double const v : mine) {
                        sum += v;
                    }
                    ns.push_back(sum / threads);
                }
            }
            Row row;
            row.name = std::format("rt/{}-floor-{}p", cas ? "cas" : "fadd", threads);
            row.ns = stat_of(std::move(ns));
            row.note = std::format("ns per increment of one shared counter, timed by each of {} "
                                   "threads; {} each back to back",
                                   threads, per);
            g_rows.push_back(std::move(row));
        }
    }
}

// One producer and one consumer on two cores, streaming u64s: the cost of
// the cache-line transfers the cached indices are there to amortise.
void bench_rt_spsc_mt()
{
    if (g_cpus.size() < 2) {
        return;
    }
    usize const items = g_quick ? 100'000 : 10'000'000;
    auto ring = must(rt::SpscRing<u64>::create(1024));
    std::vector<double> ns;
    for (int r = -1; r < g_reps; ++r) {
        std::barrier sync(2);
        std::thread producer([&] {
            pin_to(g_cpus[1]);
            sync.arrive_and_wait();
            for (u64 i = 0; i < items; ++i) {
                while (!ring.try_push(i)) {
                }
            }
        });
        u64 v = 0;
        usize got = 0;
        sync.arrive_and_wait();
        auto const t0 = std::chrono::steady_clock::now();
        while (got < items) {
            got += ring.try_pop(v) ? 1 : 0;
        }
        auto const t1 = std::chrono::steady_clock::now();
        producer.join();
        if (r >= 0) {
            ns.push_back(
                static_cast<double>(
                    std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count()) /
                static_cast<double>(items));
        }
    }
    Row row;
    row.name = "rt/spsc-2core";
    row.ns = stat_of(ns);
    row.note =
        std::format("wall ns per item; {:.0f} M items/s", 1e3 / std::max(row.ns.median, 1e-9));
    g_rows.push_back(std::move(row));
}

// --- report ----------------------------------------------------------------

// All output goes through std::format and fputs: no C varargs.
void out(std::FILE* f, std::string const& text)
{
    (void)std::fputs(text.c_str(), f);
}

void print_header(int cpu, Cycles const& cyc)
{
    std::string workers;
    for (int const c : g_cpus) {
        workers += (workers.empty() ? "" : ",") + std::to_string(c);
    }
    out(stdout, "styx_bench (feature 1 section 11, feature 2 section 14)\n");
    out(stdout, std::format("  cpu model   : {}\n", cpu_model()));
    out(stdout, std::format("  pinned cpu  : {}; multi-thread workers, one per physical core: {}\n",
                            cpu, workers));
    out(stdout, std::format("  governor    : {}\n", cpufreq(cpu, "scaling_governor")));
    out(stdout, std::format("  cur/min/max : {} / {} / {} kHz\n", cpufreq(cpu, "scaling_cur_freq"),
                            cpufreq(cpu, "scaling_min_freq"), cpufreq(cpu, "scaling_max_freq")));
    out(stdout, std::format("  no_turbo    : {} (intel_pstate)  boost: {} (cpufreq)\n",
                            read_first_line("/sys/devices/system/cpu/intel_pstate/no_turbo"),
                            read_first_line("/sys/devices/system/cpu/cpufreq/boost")));
    out(stdout, std::format("  compiler    : {}\n", __VERSION__));
    out(stdout,
        std::format("  build       : {}, flags: {}\n", STYX_BENCH_BUILD_TYPE, STYX_BENCH_FLAGS));
    out(stdout, std::format("  cycles      : {}\n", cyc.available()
                                                        ? "perf_event_open, user mode"
                                                        : "unavailable (perf_event_paranoid?)"));
    out(stdout, "                (n/a in a row on a P/E hybrid CPU: the pinned CPU is an E-core,\n"
                "                 which the generic cycles event does not count; use --cpu)\n");
    out(stdout,
        std::format("  repetitions : {}, warm-up 1; median [Q1, Q3] per operation\n\n", g_reps));
}

void print_rows(bool csv)
{
    out(stdout, std::format("{:<18} {:>24} {:>24} {:>10} {:>6}  {}\n", "case", "ns/op", "cycles/op",
                            "cyc/byte", "alloc", "note"));
    for (auto const& r : g_rows) {
        std::string const ns =
            std::format("{:.1f} [{:.1f}, {:.1f}]", r.ns.median, r.ns.q1, r.ns.q3);
        std::string cy = "n/a";
        std::string cpb = "n/a";
        if (r.cycles) {
            cy = std::format("{:.0f} [{:.0f}, {:.0f}]", r.cycles->median, r.cycles->q1,
                             r.cycles->q3);
            if (r.bytes_per_op > 0) {
                cpb = std::format("{:.2f}", r.cycles->median / r.bytes_per_op);
            }
        }
        std::string const allocs =
            STYX_BENCH_COUNT_ALLOCATIONS != 0 ? std::to_string(r.allocations) : "n/a";
        out(stdout, std::format("{:<18} {:>24} {:>24} {:>10} {:>6}  {}\n", r.name, ns, cy, cpb,
                                allocs, r.note));
    }
    if (csv) {
        out(stdout,
            "\ncase,ns_median,ns_q1,ns_q3,cycles_median,cycles_q1,cycles_q3,bytes,allocs\n");
        for (auto const& r : g_rows) {
            out(stdout,
                std::format("{},{:.2f},{:.2f},{:.2f},{:.1f},{:.1f},{:.1f},{:.0f},{}\n", r.name,
                            r.ns.median, r.ns.q1, r.ns.q3, r.cycles ? r.cycles->median : -1.0,
                            r.cycles ? r.cycles->q1 : -1.0, r.cycles ? r.cycles->q3 : -1.0,
                            r.bytes_per_op, r.allocations));
        }
    }
}

} // namespace

namespace {

int run(std::span<char* const> args)
{
    bool csv = false;
    std::string_view only;
    int cpu = sched_getcpu();
    for (usize i = 1; i < args.size(); ++i) {
        std::string_view const a = args[i];
        if (a == "--quick") {
            g_quick = true;
            g_reps = 3;
        } else if (a == "--csv") {
            csv = true;
        } else if (a == "--only" && i + 1 < args.size()) {
            only = args[++i];
        } else if (a == "--cpu" && i + 1 < args.size()) {
            std::string_view const v = args[++i];
            if (std::from_chars(std::to_address(v.begin()), std::to_address(v.end()), cpu).ec !=
                std::errc{}) {
                out(stderr, "--cpu needs a CPU number\n");
                return 2;
            }
        } else {
            out(stderr,
                std::format("usage: {} [--quick] [--cpu N] [--csv] [--only GROUP]\n", args[0]));
            return 2;
        }
    }
    cpu_set_t set;
    if (sched_getaffinity(0, sizeof set, &set) == 0) {
        // One worker per physical core, the measuring CPU's core first, so
        // a T-thread case uses T cores rather than hyperthread siblings
        // (which share execution units and would look like poor scaling).
        // Cores are told apart by package and core id; on hybrid CPUs the
        // P-cores and E-cores also differ in maximum frequency, which the
        // header prints for the measuring CPU only.
        auto core_of = [](int c) {
            auto const base = "/sys/devices/system/cpu/cpu" + std::to_string(c) + "/topology/";
            return read_first_line((base + "physical_package_id").c_str()) + "/" +
                   read_first_line((base + "core_id").c_str());
        };
        std::vector<std::string> seen;
        auto add = [&](int c) {
            auto const id = core_of(c);
            if (std::ranges::find(seen, id) == seen.end()) {
                seen.push_back(id);
                g_cpus.push_back(c);
            }
        };
        add(cpu);
        for (int c = 0; c < CPU_SETSIZE; ++c) {
            if (CPU_ISSET(c, &set)) {
                add(c);
            }
        }
    }
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof set, &set) != 0) {
        out(stderr, std::format("sched_setaffinity to CPU {} failed\n", cpu));
        return 2;
    }

    RcuThread const rcu;
    Cycles const cyc;
    print_header(cpu, cyc);
    // --only GROUP runs one group (aead, io, rx, tx, handshake, rt, engine, lifecycle, mt).
    auto const on = [&](std::string_view g) {
        return only.empty() || only == g;
    };
    if (on("aead")) {
        bench_aead(cyc);
    }
    if (on("io")) {
        bench_io_csum(cyc);
        bench_io_segment_coalesce(cyc);
    }
    if (on("rx")) {
        bench_rx(cyc);
    }
    if (on("tx")) {
        bench_tx(cyc);
    }
    if (on("handshake")) {
        bench_handshake(cyc);
    }
    if (on("rt")) {
        bench_rt_spsc(cyc);
        bench_rt_mpsc(cyc);
        bench_rt_pool(cyc);
        bench_rt_seqlock(cyc);
        bench_rt_clock(cyc);
        bench_rt_timer(cyc);
    }
    if (on("engine")) {
        bench_engine_pipeline(cyc);
    }
    if (on("lifecycle")) {
        bench_lifecycle_step(cyc);
    }
    if (on("mt")) {
        bench_tx_mt(); // from here on: cases that start other threads
        bench_rt_spsc_mt();
        bench_rt_mpsc_mt();
        bench_rt_shared_counter_mt();
    }
    print_rows(csv);

    // The single-thread hot-path rows must not allocate (invariant 9).
    int status = 0;
    for (auto const& r : g_rows) {
        bool const hot =
            r.name.starts_with("rx/") || r.name.starts_with("tx/") || r.name.starts_with("aead/") ||
            (r.name.starts_with("rt/") && !r.name.ends_with("p") && !r.name.ends_with("core"));
        if ((hot && r.allocations != 0) || r.note.find("FAIL") != std::string::npos ||
            r.note.find("NOT ALL") != std::string::npos) {
            out(stderr,
                std::format("FAIL: {} ({} allocations; {})\n", r.name, r.allocations, r.note));
            status = 1;
        }
    }
    return status;
}

} // namespace

int main(int argc, char** argv)
{
    // The harness is not engine code: std::format and std::string may throw
    // (bad_alloc). Report instead of terminating.
    try {
        return run(std::span<char* const>(argv, static_cast<usize>(argc)));
    } catch (std::exception const& e) {
        (void)std::fputs(e.what(), stderr);
        (void)std::fputs("\n", stderr);
    } catch (...) {
        (void)std::fputs("unknown exception\n", stderr);
    }
    return 3;
}
