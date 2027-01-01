// Feature 5 §11.2, decision 0060: the order in which the engine writes each
// inner TCP flow to the TUN. A segment that fills a gap below the flow's
// highest byte went backwards if its IPv4 ID is older than the newest seen;
// a newer ID is the sender's resend after a loss.

#include "hooks.hpp"

#include "styx/core/types.hpp"
#include "styx/engine/inject.hpp"
#include "styx/io/headers.hpp"
#include "styx/proto/messages.hpp"

#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <span>
#include <vector>

namespace styx::testhooks {
namespace {

constexpr usize max_flows = 4096; // open addressing; more are counted, not tracked
constexpr usize max_gaps = 16;    // per flow; more are counted as overflow

struct Gap {
    u32 start = 0;
    u32 end = 0;
};

struct Flow {
    std::array<u8, 37> key{}; // family, addresses, ports
    bool used = false;
    bool seen = false;
    u32 high = 0;    // one past the highest sequence number written
    u16 last_id = 0; // the newest IPv4 ID written
    std::array<Gap, max_gaps> gaps{};
    usize gap_n = 0;
};

struct Totals {
    u64 segments = 0;
    u64 backwards = 0; // filled a gap with an older ID: written after a later segment
    u64 refills = 0;   // filled a gap with a newer ID: resent after a loss
    u64 resends = 0;   // wholly behind high, no gap: the sender's own resend
    u64 untracked = 0; // the flow table or a gap list was full
    u64 flows = 0;
};

// NOLINTBEGIN(*-avoid-non-const-global-variables): shared by the workers, under the lock
std::mutex lock;
std::vector<Flow> flows; // sized by arm_flow_order, before the workers start
std::vector<u8> packet;  // one reassembled write
Totals totals;
std::atomic<bool> on{false};
// NOLINTEND(*-avoid-non-const-global-variables)

[[nodiscard]] bool before(u32 a, u32 b) noexcept
{
    return static_cast<i32>(a - b) < 0;
}

[[nodiscard]] Flow* find(std::array<u8, 37> const& key) noexcept
{
    usize h = 1469598103U;
    for (u8 const b : key) {
        h = (h ^ b) * 16777619U;
    }
    for (usize i = 0; i < max_flows; ++i) {
        Flow& f = flows[(h + i) % max_flows];
        if (!f.used) {
            f.used = true;
            f.key = key;
            ++totals.flows;
            return &f;
        }
        if (f.key == key) {
            return &f;
        }
    }
    return nullptr;
}

// Removes [s, e) from f's gaps; true if any gap shrank.
bool fill(Flow& f, u32 s, u32 e) noexcept
{
    bool hit = false;
    std::array<Gap, max_gaps> kept{};
    usize n = 0;
    for (usize i = 0; i < f.gap_n; ++i) {
        Gap const g = f.gaps.at(i);
        if (!before(s, g.end) || !before(g.start, e)) {
            kept.at(n++) = g; // no overlap
            continue;
        }
        hit = true;
        if (before(g.start, s) && n < max_gaps) {
            kept.at(n++) = Gap{.start = g.start, .end = s};
        }
        if (before(e, g.end)) {
            if (n < max_gaps) {
                kept.at(n++) = Gap{.start = e, .end = g.end};
            } else {
                ++totals.untracked;
            }
        }
    }
    f.gaps = kept;
    f.gap_n = n;
    return hit;
}

[[nodiscard]] bool id_before(u16 a, u16 b) noexcept
{
    return static_cast<i16>(a - b) < 0;
}

// One write of `segs` segments (a GSO write carries consecutive IPv4 IDs).
void note(std::span<u8 const> p, usize segs) noexcept
{
    auto const h = io::parse_inner(p);
    if (!h || h->l4 != io::ip_proto::tcp || h->total_len != p.size() || h->payload_len() == 0) {
        return;
    }
    if (h->family != proto::IpFamily::v4) {
        ++totals.untracked; // no ID to tell a resend from a late original
        return;
    }
    u16 const id = io::load_be16(p, io::off::ipv4_id);
    auto const id_last = static_cast<u16>(id + segs - 1);
    std::array<u8, 37> key{};
    key[0] = static_cast<u8>(h->family);
    bool const v4 = h->family == proto::IpFamily::v4;
    usize const addr_at = v4 ? io::off::ipv4_source : io::off::ipv6_source;
    usize const addr_len = v4 ? 8 : 32;
    std::memcpy(&key[1], p.subspan(addr_at, addr_len).data(), addr_len);
    std::memcpy(&key[33], p.subspan(h->l4_offset(), 4).data(), 4);
    u32 const s = io::load_be32(p, h->l4_offset() + io::off::tcp_sequence);
    u32 const e = s + static_cast<u32>(h->payload_len());
    ++totals.segments;
    Flow* const f = find(key);
    if (f == nullptr) {
        ++totals.untracked;
        return;
    }
    if (!f->seen) {
        f->seen = true;
        f->high = e;
        f->last_id = id_last;
        return;
    }
    bool const older = id_before(id, f->last_id);
    if (id_before(f->last_id, id_last)) {
        f->last_id = id_last;
    }
    if (!before(s, f->high)) {
        if (before(f->high, s)) {
            if (f->gap_n < max_gaps) {
                f->gaps.at(f->gap_n++) = Gap{.start = f->high, .end = s};
            } else {
                ++totals.untracked;
            }
        }
        f->high = e;
        return;
    }
    if (fill(*f, s, e)) {
        ++(older ? totals.backwards : totals.refills);
    } else if (!before(f->high, e)) {
        ++totals.resends;
    }
    if (before(f->high, e)) {
        f->high = e;
    }
}

} // namespace

void arm_flow_order(HookOptions const& hooks) noexcept
{
    if (hooks.flow_order) {
        flows.resize(max_flows);
        packet.resize(io::max_ip_len);
        on.store(true, std::memory_order_release);
    }
}

void report_flow_order() noexcept
{
    if (!on.load(std::memory_order_acquire)) {
        return;
    }
    std::scoped_lock const g(lock);
    std::array<char, 200> line{};
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): a fixed buffer, no allocation
    int const n = std::snprintf(line.data(), line.size(),
                                "styx-engine: flow-order flows=%llu segments=%llu backwards=%llu "
                                "refills=%llu resends=%llu untracked=%llu\n",
                                static_cast<unsigned long long>(totals.flows),
                                static_cast<unsigned long long>(totals.segments),
                                static_cast<unsigned long long>(totals.backwards),
                                static_cast<unsigned long long>(totals.refills),
                                static_cast<unsigned long long>(totals.resends),
                                static_cast<unsigned long long>(totals.untracked));
    if (n > 0) {
        [[maybe_unused]] auto const w = ::write(STDERR_FILENO, line.data(), static_cast<usize>(n));
    }
}

} // namespace styx::testhooks

namespace styx::engine {

void tun_fault_point(std::span<std::span<u8 const> const> pieces) noexcept
{
    using namespace styx::testhooks;
    if (!on.load(std::memory_order_acquire)) {
        return;
    }
    std::scoped_lock const g(lock);
    usize n = 0;
    for (auto const piece : pieces) {
        usize const k = std::min(piece.size(), packet.size() - n);
        std::memcpy(std::span(packet).subspan(n).data(), piece.data(), k);
        n += k;
    }
    note(std::span<u8 const>(packet).first(n), pieces.size());
}

} // namespace styx::engine
