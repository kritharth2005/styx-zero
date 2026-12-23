#pragma once

// Lifecycle constants (feature 3 §2). The protocol's come from
// styx/proto/constants.hpp (Feature 1); the rest are Styx's own policy.
// Every value is in nanoseconds unless its name says otherwise.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/proto/constants.hpp"

#include <array>

namespace styx::lifecycle {

inline constexpr i64 rekey_after_time_ns = proto::rekey_after_time_s * ns_per_s;   // 120 s
inline constexpr i64 reject_after_time_ns = proto::reject_after_time_s * ns_per_s; // 180 s
inline constexpr i64 rekey_timeout_ns = proto::rekey_timeout_s * ns_per_s;         // 5 s
inline constexpr i64 retry_jitter_max_ns = proto::rekey_timeout_jitter_max_ms * ns_per_ms;
inline constexpr i64 keepalive_timeout_ns = proto::keepalive_timeout_s * ns_per_s; // 10 s
// The stale rule: data sent and nothing received for 15 s, plus jitter.
inline constexpr i64 stale_after_ns = keepalive_timeout_ns + rekey_timeout_ns;
// Keys and pending handshake state are zeroed 540 s after the later of the
// last derivation and the last initiation (decision 0031).
inline constexpr i64 zero_after_ns = proto::wipe_keys_after_s * ns_per_s;

// Retransmissions: WireGuard gives up when the attempt counter is past 18,
// after 19 retransmissions (decision 0031).
inline constexpr u8 max_retries = 18;
static_assert(max_retries == proto::rekey_attempt_time_s / proto::rekey_timeout_s);

// A7: `Unresponsive` after this many unanswered attempts during a rekey.
inline constexpr u8 unresponsive_after = 2;

// A2: always-on backoff past the budget, each plus U(0, 25 %).
inline constexpr std::array<i64, 3> backoff_steps_ns = {10 * ns_per_s, 20 * ns_per_s,
                                                        30 * ns_per_s};

// A5: the always-on probe after this long with nothing authenticated
// received. Per peer; 0 disables it.
inline constexpr u16 default_probe_after_s = 30;

// A8: fan-out events are processed in batches of this many peers, and the
// initiations they cause are spread at this rate.
inline constexpr usize fanout_batch = 256;
inline constexpr i64 fanout_initiations_per_s = 1'000;

} // namespace styx::lifecycle
