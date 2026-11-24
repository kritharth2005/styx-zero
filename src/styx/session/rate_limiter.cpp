#include "styx/session/rate_limiter.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/blake2s.hpp"
#include "styx/session/cookie.hpp"
#include "styx/session/random.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <limits>
#include <span>

namespace styx::session {
namespace {

// Orders empty ways before any used one when choosing what to replace.
constexpr i64 empty_slot = std::numeric_limits<i64>::min();

} // namespace

RateLimiter::RateLimiter(RateLimiterConfig config, RandomSource& rng)
    : cost_ns_(ns_per_s / static_cast<i64>(config.per_second))
    , max_credit_ns_(cost_ns_ * static_cast<i64>(config.burst))
    , set_mask_(config.sets - 1)
{
    STYX_ASSERT(config.per_second > 0);
    STYX_ASSERT(config.burst > 0);
    STYX_ASSERT(std::has_single_bit(config.sets));
    rng.fill(hash_key_);
    table_.resize(config.sets * ways); // the only allocation, at construction
}

usize RateLimiter::set_of(SourceAddress const& src) const noexcept
{
    // Keyed BLAKE2s of length ‖ address, so IPv4 and IPv6 never collide by
    // construction and an attacker cannot predict the set.
    std::array<u8, 1 + 16> input{};
    input[0] = src.ip_len;
    auto const ip = src.ip_bytes();
    std::ranges::copy(ip, input.begin() + 1);
    std::array<u8, crypto::mac_size> h{};
    crypto::mac(h, hash_key_, std::span{input}.first(1 + ip.size()));
    u64 v = 0;
    for (usize i = 0; i < 8; ++i) {
        v |= static_cast<u64>(h.at(i)) << (8U * i);
    }
    return static_cast<usize>(v) & set_mask_;
}

bool RateLimiter::allow(SourceAddress const& src, MonoTime now) noexcept
{
    auto const ip = src.ip_bytes();
    auto set = std::span{table_}.subspan(set_of(src) * ways, ways);
    Entry* entry = nullptr;
    for (auto& e : set) {
        if (e.ip_len == src.ip_len && std::ranges::equal(std::span{e.ip}.first(e.ip_len), ip)) {
            entry = &e;
            break;
        }
    }
    if (entry == nullptr) {
        // Take an empty way, else the least recently used one. A new entry
        // starts with a full bucket.
        entry = &*std::ranges::min_element(set, [](Entry const& a, Entry const& b) {
            return (a.ip_len == 0 ? MonoTime{empty_slot} : a.last) <
                   (b.ip_len == 0 ? MonoTime{empty_slot} : b.last);
        });
        *entry =
            Entry{.ip = src.ip, .ip_len = src.ip_len, .credit_ns = max_credit_ns_, .last = now};
    }
    if (now > entry->last) {
        entry->credit_ns = std::min(max_credit_ns_, entry->credit_ns + (now - entry->last));
        entry->last = now;
    }
    if (entry->credit_ns < cost_ns_) {
        return false;
    }
    entry->credit_ns -= cost_ns_;
    return true;
}

} // namespace styx::session
