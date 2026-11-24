#pragma once

// Protocol constants (feature 1 §1, §2.2, §7). Values come from WireGuard
// (A1). Nothing else in the library may hard-code them (§0, A1).

#include "styx/core/types.hpp"

#include <limits>
#include <string_view>

namespace styx::proto {

// §1.6: one version today. A second version is an addition here (its header
// values and identifier strings), not a rewrite.
enum class ProtocolVersion : u8 {
    v1,
};

// §1.1: the header word, compared whole (it is 32-bit little-endian on the
// wire). Only the words 1..4 are valid, so a u8 holds every value.
enum class MessageType : u8 {
    initiation = 1,
    response = 2,
    cookie_reply = 3,
    data = 4,
};

namespace v1 {

inline constexpr std::string_view construction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
inline constexpr std::string_view identifier = "WireGuard v1 zx2c4 Jason@zx2c4.com";
inline constexpr std::string_view label_mac1 = "mac1----";
inline constexpr std::string_view label_cookie = "cookie--";

} // namespace v1

// §1.2 to §1.5. Data messages have no fixed length (decision 0005).
inline constexpr usize initiation_size = 148;
inline constexpr usize response_size = 92;
inline constexpr usize cookie_reply_size = 64;
inline constexpr usize data_header_size = 16;
inline constexpr usize data_min_size = 32; // header + empty plaintext + 16-byte tag
inline constexpr usize padding_multiple = 16;

// §7.
inline constexpr u64 rekey_after_messages = u64{1} << 60U;
inline constexpr u64 reject_after_messages =
    std::numeric_limits<u64>::max() - (u64{1} << 13U); // 2^64 − 2^13 − 1 (decision 0006)
inline constexpr i64 rekey_after_time_s = 120;
inline constexpr i64 reject_after_time_s = 180;
inline constexpr i64 rekey_attempt_time_s = 90;
inline constexpr i64 rekey_timeout_s = 5;
inline constexpr i64 rekey_timeout_jitter_max_ms = 333;
inline constexpr i64 keepalive_timeout_s = 10;
inline constexpr i64 receive_rekey_age_s = 165;
inline constexpr i64 cookie_secret_rotation_s = 120;
inline constexpr i64 cookie_lifetime_at_initiator_s = 115;
inline constexpr i64 wipe_keys_after_s = 540;
inline constexpr i64 initiation_flood_interval_ms = 20;

// §3 step 4: default per-source token bucket.
inline constexpr u32 default_initiations_per_second = 20;
inline constexpr u32 default_initiation_burst = 5;

// §2.3, decision 0006.
inline constexpr u64 tai64n_base = (u64{1} << 62U) + 10;
inline constexpr u32 timestamp_step_ns = u32{1} << 24U;

// §6.2: RFC 6479 window of 128 u64 words.
inline constexpr usize replay_ring_words = 128;
inline constexpr usize replay_window = (replay_ring_words * 64) - 64; // 8128 counters

static_assert(sizeof(u64) == 8, "counters are 64-bit on every target (§5)");

} // namespace styx::proto
