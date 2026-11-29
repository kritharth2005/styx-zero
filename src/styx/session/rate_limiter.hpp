#pragma once

// §3 step 4: a token bucket per source (default 20 initiations per second,
// burst 5). The source is the full address for IPv4 and the /64 prefix for
// IPv6, since one host usually holds a whole /64 (decision 0014). The
// pipeline consults it only under load (decision 0014).
//
// Fixed memory, no allocation after construction (invariant 9): a
// set-associative table indexed by a keyed hash of the address. The key is
// random, so an attacker cannot aim many addresses at one set to evict a
// victim's bucket. A full set evicts its least recently used entry; an
// evicted address starts again with a full bucket, which only ever lets
// through at most `burst` more initiations.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/proto/constants.hpp"
#include "styx/session/cookie.hpp"
#include "styx/session/random.hpp"

#include <array>
#include <span>
#include <vector>

namespace styx::session {

struct RateLimiterConfig {
    u32 per_second = proto::default_initiations_per_second;
    u32 burst = proto::default_initiation_burst;
    usize sets = 1024; // power of two
};

class RateLimiter {
public:
    RateLimiter(RateLimiterConfig config, RandomSource& rng);

    // Takes one token from `src`'s bucket if it has one. Only the address
    // (for IPv6, its /64 prefix) is used, not the port.
    [[nodiscard]] bool allow(SourceAddress const& src, MonoTime now) noexcept;

private:
    static constexpr usize ways = 4;
    // The bucket key: 4 bytes of IPv4 address or 8 bytes of IPv6 prefix.
    // The two lengths differ, so the families never share a bucket.
    static constexpr usize v6_prefix_bytes = 8;
    struct Entry {
        std::array<u8, v6_prefix_bytes> key{};
        u8 key_len = 0;    // 0: empty
        i64 credit_ns = 0; // tokens, as nanoseconds of refill time
        MonoTime last{};
    };

    [[nodiscard]] static std::span<u8 const> key_of(SourceAddress const& src) noexcept;
    [[nodiscard]] usize set_of(std::span<u8 const> key) const noexcept;

    i64 cost_ns_;
    i64 max_credit_ns_;
    usize set_mask_;
    std::array<u8, 16> hash_key_{}; // keys the set index; not a protocol secret
    std::vector<Entry> table_;      // sized once, in the constructor
};

} // namespace styx::session
