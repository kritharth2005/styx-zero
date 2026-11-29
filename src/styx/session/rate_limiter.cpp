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

std::span<u8 const> RateLimiter::key_of(SourceAddress const& src) noexcept
{
    auto const ip = src.ip_bytes();
    return src.ip_len == 16 ? ip.first(v6_prefix_bytes) : ip;
}

usize RateLimiter::set_of(std::span<u8 const> key) const noexcept
{
    // Keyed BLAKE2s of length ‖ key, so IPv4 and IPv6 never collide by
    // construction and an attacker cannot predict the set.
    std::array<u8, 1 + v6_prefix_bytes> input{};
    input[0] = static_cast<u8>(key.size());
    std::ranges::copy(key, input.begin() + 1);
    std::array<u8, crypto::mac_size> h{};
    crypto::mac(h, hash_key_, std::span{input}.first(1 + key.size()));
    u64 v = 0;
    for (usize i = 0; i < 8; ++i) {
        v |= static_cast<u64>(h.at(i)) << (8U * i);
    }
    return static_cast<usize>(v) & set_mask_;
}

bool RateLimiter::allow(SourceAddress const& src, MonoTime now) noexcept
{
    auto const key = key_of(src);
    bool const known_family = key.size() == 4 || key.size() == v6_prefix_bytes;
    STYX_ASSERT(known_family);
    auto set = std::span{table_}.subspan(set_of(key) * ways, ways);
    Entry* entry = nullptr;
    for (auto& e : set) {
        if (e.key_len == key.size() && std::ranges::equal(std::span{e.key}.first(e.key_len), key)) {
            entry = &e;
            break;
        }
    }
    if (entry == nullptr) {
        // Take an empty way, else the least recently used one. A new entry
        // starts with a full bucket.
        entry = &*std::ranges::min_element(set, [](Entry const& a, Entry const& b) {
            return (a.key_len == 0 ? MonoTime{empty_slot} : a.last) <
                   (b.key_len == 0 ? MonoTime{empty_slot} : b.last);
        });
        *entry =
            Entry{.key_len = static_cast<u8>(key.size()), .credit_ns = max_credit_ns_, .last = now};
        std::ranges::copy(key, entry->key.begin());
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
