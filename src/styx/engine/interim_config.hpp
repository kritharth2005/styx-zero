#pragma once

// The interim config file (feature 2 §9.1): `styx-engine --config <path>`,
// in the format `wg showconf` prints, plus a [Styx] section. Replaced by
// Feature 8; nothing outside this file and its .cpp knows the format.
//
//   [Interface]  PrivateKey (required), ListenPort (required), FwMark
//   [Peer]       PublicKey (required), PresharedKey, AllowedIPs (repeatable,
//                comma-separated), Endpoint (IPv4:port or [IPv6]:port, no
//                host names), PersistentKeepalive (seconds or "off")
//   [Styx]       InterfaceName, MTU, Workers, MaxPeers, PoolLarge, PoolSmall
//   [StyxPeer]   (feature 3 §10.1; repeatable, any order) PublicKey
//                (required, must match a [Peer]), Mode (on-demand,
//                always-on or disabled), Roam (on or off), ProbeAfter
//                (seconds, 0 disables). At most one per peer.
//
// Section and key names are matched without regard to case, as wg(8)
// does. '#' and ';' start a comment. Unknown sections and keys are errors,
// as are repeated keys other than AllowedIPs. Error messages name the line
// and the key, never a value (a value may be a key).

#include "styx/core/types.hpp"
#include "styx/engine/config.hpp"

#include <sys/types.h>

#include <expected>
#include <string>
#include <string_view>

namespace styx::engine {

// The file's size limit: far above any real config (a peer is about 200
// bytes), low enough that reading it is cheap and bounded.
inline constexpr usize max_config_bytes = usize{1} << 20;

// Parses config text. Pure: no I/O, so the fuzz target and unit tests use
// it directly.
[[nodiscard]] std::expected<EngineConfig, ConfigError> parse_config(std::string_view text);

// §9.1: the file must be owned by `required_owner` (root) and not
// readable, writable or executable by group or others.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct POSIX types (uid_t, mode_t)
[[nodiscard]] std::expected<void, ConfigError> check_config_file(uid_t owner, mode_t mode,
                                                                 uid_t required_owner);

class InterimConfigFile final : public ConfigSource {
public:
    explicit InterimConfigFile(std::string path, uid_t required_owner = 0)
        : path_(std::move(path))
        , required_owner_(required_owner)
    {
    }
    // Reads, checks and parses the file; zeroizes the read buffer.
    [[nodiscard]] std::expected<EngineConfig, ConfigError> load() override;

private:
    std::string path_;
    uid_t required_owner_;
};

} // namespace styx::engine
