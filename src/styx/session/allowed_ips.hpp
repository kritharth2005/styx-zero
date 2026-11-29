#pragma once

// Allowed IPs (feature 1 §6.1 step 12): per peer, the inner source addresses
// it may send from. In this feature a per-peer list of prefixes with a
// linear match, behind this interface; a later feature replaces it with a
// shared trie (§6.1).
//
// Fixed after configuration: the data path only reads it.

#include "styx/core/types.hpp"
#include "styx/proto/messages.hpp"

#include <algorithm>
#include <array>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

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

class AllowedIps {
public:
    void assign(std::span<IpPrefix const> prefixes)
    {
        prefixes_.assign(prefixes.begin(), prefixes.end());
    }

    [[nodiscard]] bool contains(proto::IpFamily f, std::span<u8 const> addr) const noexcept
    {
        return std::ranges::any_of(prefixes_,
                                   [&](IpPrefix const& p) { return p.contains(f, addr); });
    }

private:
    std::vector<IpPrefix> prefixes_; // set at configuration, never on the data path
};

} // namespace styx::session
