#pragma once

// An allowed-IPs prefix (feature 1 §6.1 step 12). Feature 5 §6.2 keeps every
// peer's prefixes in one PrefixTrie (prefix_trie.hpp).

#include "styx/core/types.hpp"
#include "styx/proto/messages.hpp"

#include <array>
#include <optional>
#include <span>
#include <string_view>

namespace styx::session {

struct IpPrefix {
    proto::IpFamily family = proto::IpFamily::v4;
    std::array<u8, 16> address{}; // network order; bits past `bits` are zero
    u8 bits = 0;                  // ≤ 32 for IPv4, ≤ 128 for IPv6

    // "10.0.0.0/8" or "fd00::/64" (configuration text, not network input).
    // Host bits are cleared. Empty on malformed text or a prefix length out
    // of range.
    [[nodiscard]] static std::optional<IpPrefix> parse(std::string_view text) noexcept;

    [[nodiscard]] bool contains(proto::IpFamily f, std::span<u8 const> addr) const noexcept;
};

} // namespace styx::session
