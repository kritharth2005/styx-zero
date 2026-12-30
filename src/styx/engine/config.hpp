#pragma once

// The engine's configuration and the interface it is read through (feature
// 2 §9.1). The interim source is a file in `wg showconf` format
// (interim_config.hpp); Feature 8 replaces it with persisted desired state,
// behind the same ConfigSource interface.
//
// Secrets (the private key and preshared keys) are held in zeroizing
// Secret types from the moment they are decoded; the engine moves them
// into locked memory at startup (§8.1 step 6) and the config is destroyed.

#include "styx/core/types.hpp"
#include "styx/crypto/secret.hpp"
#include "styx/crypto/x25519.hpp"
#include "styx/lifecycle/automaton.hpp"
#include "styx/lifecycle/constants.hpp"
#include "styx/session/allowed_ips.hpp"

#include <netinet/in.h>

#include <expected>
#include <optional>
#include <string>
#include <vector>

namespace styx::engine {

inline constexpr u32 default_mtu = 1420; // WireGuard's default

struct PeerConfig {
    crypto::X25519PublicKey public_key{};
    crypto::SecretKey32 psk; // 32 zero bytes when the config has none (WireGuard's rule)
    std::vector<session::IpPrefix> allowed_ips;
    // IPv4 endpoints in IPv4-mapped form, for the dual-stack sockets.
    std::optional<sockaddr_in6> endpoint;
    u16 persistent_keepalive_s = 0; // 0: off
    // Feature 3 §10.1, [StyxPeer]. Roam is parsed now and acted on in M4.
    lifecycle::Intent intent = lifecycle::Intent::on_demand;
    u16 probe_after_s = lifecycle::default_probe_after_s; // always-on only; 0: off
    bool roam = true;
    bool path_mtu = true; // Feature 6 §7: PathMtu = auto (Assumption)
};

inline constexpr u32 default_socket_buffer = 4U << 20; // Feature 4 A4, per worker socket

struct EngineConfig {
    crypto::SecretKey32 private_key;
    u16 listen_port = 0;
    u32 fwmark = 0;
    std::vector<PeerConfig> peers;

    // [Styx]
    std::string interface_name = "styx0";
    u32 mtu = default_mtu;
    u32 workers = 1;      // A3: 1 to 64
    u32 max_peers = 64;   // peer arrays are sized from it (§7)
    u32 pool_large = 256; // Feature 5 §8 (was 128, Feature 4 A5)
    u32 pool_small = 1024;
    u32 socket_recv_buffer = default_socket_buffer;
    u32 socket_send_buffer = default_socket_buffer;
    // Feature 4 §10: auto uses the offloads the kernel accepts; off keeps
    // single-packet I/O.
    bool offload = true;
};

// Limits the parser enforces.
inline constexpr u32 max_workers = 64;
inline constexpr u32 max_max_peers = 65536;
inline constexpr u32 min_mtu = 576;
inline constexpr u32 min_pool_large = 16; // §8.4: a GRO receive takes 8, a TUN read 2
// A received datagram for an inner packet of `mtu` bytes is 16 + mtu + up
// to 15 bytes of padding + 16, and it must fit a Small buffer after the
// 256-byte headroom (§5.1): 2048 - 256 - 47 = 1745.
inline constexpr u32 max_mtu = 1745;

struct ConfigError {
    u32 line = 0;        // 0: not tied to one line
    std::string message; // names the key or rule; never a value from the file
};

class ConfigSource {
public:
    ConfigSource() = default;
    virtual ~ConfigSource() = default;
    ConfigSource(ConfigSource const&) = delete;
    ConfigSource& operator=(ConfigSource const&) = delete;
    ConfigSource(ConfigSource&&) = delete;
    ConfigSource& operator=(ConfigSource&&) = delete;

    [[nodiscard]] virtual std::expected<EngineConfig, ConfigError> load() = 0;
};

} // namespace styx::engine
