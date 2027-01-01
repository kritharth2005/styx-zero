#include "styx/engine/interim_config.hpp"

#include "styx/core/types.hpp"
#include "styx/crypto/secret.hpp"
#include "styx/crypto/x25519.hpp"
#include "styx/engine/config.hpp"
#include "styx/lifecycle/automaton.hpp"
#include "styx/lifecycle/constants.hpp"
#include "styx/os/error.hpp"
#include "styx/os/file.hpp"
#include "styx/os/tun.hpp"
#include "styx/os/udp.hpp"
#include "styx/session/allowed_ips.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace styx::engine {
namespace {

enum class Section : u8 { none, interface, peer, styx, styx_peer };

// Bits for "this key was already given in this section".
enum Key : u32 {
    k_private_key = 1U << 0,
    k_listen_port = 1U << 1,
    k_fwmark = 1U << 2,
    k_public_key = 1U << 3,
    k_preshared_key = 1U << 4,
    k_endpoint = 1U << 5,
    k_keepalive = 1U << 6,
    k_interface_name = 1U << 7,
    k_mtu = 1U << 8,
    k_workers = 1U << 9,
    k_max_peers = 1U << 10,
    k_pool_large = 1U << 11,
    k_pool_small = 1U << 12,
    k_mode = 1U << 13,
    k_roam = 1U << 14,
    k_probe_after = 1U << 15,
    k_offload = 1U << 16,
    k_socket_recv_buffer = 1U << 17,
    k_socket_send_buffer = 1U << 18,
    k_path_mtu = 1U << 19,
};

constexpr std::string_view whitespace = " \t\r";
constexpr u64 max_port = 65535;
constexpr u64 max_u16 = 65535;
constexpr u64 max_u32 = 0xffffffffU;
constexpr int decimal = 10;
constexpr int hexadecimal = 16;
constexpr u64 min_socket_buffer = 4096;
constexpr u64 max_socket_buffer = u64{1} << 30; // setsockopt takes an int, which the kernel doubles
constexpr u64 kib = u64{1} << 10;
constexpr u64 mib = u64{1} << 20;

// One `Key = value` line.
struct Field {
    std::string_view key;
    std::string_view value;
};

struct Range {
    u64 min = 0;
    u64 max = 0;
    bool hex_ok = false; // FwMark also takes 0x hex
};

std::string_view trim(std::string_view s) noexcept
{
    auto const b = s.find_first_not_of(whitespace);
    if (b == std::string_view::npos) {
        return {};
    }
    auto const e = s.find_last_not_of(whitespace);
    return s.substr(b, e - b + 1);
}

bool iequals(std::string_view a, std::string_view b) noexcept
{
    return a.size() == b.size() && std::ranges::equal(a, b, [](char x, char y) {
               auto const lower = [](char c) {
                   return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
               };
               return lower(x) == lower(y);
           });
}

// A decimal number in the range (or 0x hex where the range allows it).
std::optional<u64> parse_number(std::string_view s, Range r) noexcept
{
    int base = decimal;
    if (r.hex_ok && s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s.remove_prefix(2);
        base = hexadecimal;
    }
    u64 v = 0;
    auto const [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v, base);
    if (s.empty() || ec != std::errc{} || end != s.data() + s.size() || v < r.min || v > r.max) {
        return std::nullopt;
    }
    return v;
}

// The value of one standard base64 character (RFC 4648 §4), or -1.
int sextet(char c) noexcept
{
    constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    auto const at = alphabet.find(c);
    return at == std::string_view::npos ? -1 : static_cast<int>(at);
}

// A 32-byte key in standard base64 (44 characters, one '=' of padding), as
// wg(8) prints it, decoded straight into `out`.
bool decode_key(std::string_view b64, std::span<u8, 32> out) noexcept
{
    constexpr usize encoded = 44;
    if (b64.size() != encoded || b64.back() != '=') {
        return false;
    }
    constexpr u32 bits_per_char = 6;
    u32 acc = 0;
    u32 bits = 0;
    usize n = 0;
    for (char const c : b64.substr(0, encoded - 1)) {
        int const v = sextet(c);
        if (v < 0) {
            return false;
        }
        acc = (acc << bits_per_char) | static_cast<u32>(v);
        bits += bits_per_char;
        if (bits >= 8) {
            bits -= 8;
            if (n < out.size()) {
                out[n++] = static_cast<u8>(acc >> bits);
            }
        }
    }
    // 43 sextets are 258 bits: 32 bytes and 2 bits that must be zero.
    bool const canonical = n == out.size() && (acc & ((1U << bits) - 1)) == 0;
    crypto::zeroize(std::as_writable_bytes(std::span(&acc, 1))); // held key bits (invariant 6)
    return canonical;
}

std::optional<sockaddr_in6> parse_endpoint(std::string_view s) noexcept
{
    std::string_view host;
    std::string_view port;
    if (!s.empty() && s.front() == '[') {
        auto const close = s.find(']');
        if (close == std::string_view::npos || close + 1 >= s.size() || s[close + 1] != ':') {
            return std::nullopt;
        }
        host = s.substr(1, close - 1);
        port = s.substr(close + 2);
    } else {
        auto const colon = s.rfind(':');
        if (colon == std::string_view::npos) {
            return std::nullopt;
        }
        host = s.substr(0, colon);
        port = s.substr(colon + 1);
    }
    auto const p = parse_number(port, {.min = 1, .max = max_port});
    if (!p || host.empty() || host.size() >= INET6_ADDRSTRLEN) {
        return std::nullopt;
    }
    std::array<char, INET6_ADDRSTRLEN> text{};
    std::ranges::copy(host, text.begin());
    sockaddr_in v4{};
    if (::inet_pton(AF_INET, text.data(), &v4.sin_addr) == 1) {
        v4.sin_family = AF_INET;
        v4.sin_port = htons(static_cast<u16>(*p));
        return os::mapped(v4);
    }
    sockaddr_in6 v6{};
    if (::inet_pton(AF_INET6, text.data(), &v6.sin6_addr) == 1) {
        v6.sin6_family = AF_INET6;
        v6.sin6_port = htons(static_cast<u16>(*p));
        return v6;
    }
    return std::nullopt; // host names are not resolved: the engine does no DNS
}

bool valid_interface_name(std::string_view s) noexcept
{
    return !s.empty() && s.size() <= os::max_interface_name && s != "." && s != ".." &&
           std::ranges::all_of(s, [](char c) {
               return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                      c == '-' || c == '_' || c == '.';
           });
}

class Parser {
public:
    std::expected<EngineConfig, ConfigError> run(std::string_view text)
    {
        usize pos = 0;
        while (pos <= text.size() && !failed_) {
            auto const nl = text.find('\n', pos);
            auto const end = nl == std::string_view::npos ? text.size() : nl;
            ++line_;
            line(text.substr(pos, end - pos));
            pos = end + 1;
        }
        if (!failed_) {
            finish();
        }
        if (failed_) {
            return std::unexpected(std::move(error_));
        }
        return std::move(cfg_);
    }

private:
    void fail(std::string message, bool on_line = true)
    {
        if (!failed_) {
            failed_ = true;
            error_ = ConfigError{.line = on_line ? line_ : 0, .message = std::move(message)};
        }
    }

    void line(std::string_view raw)
    {
        auto const comment = raw.find_first_of("#;");
        std::string_view const s = trim(raw.substr(0, comment));
        if (s.empty()) {
            return;
        }
        if (s.front() == '[') {
            header(s);
            return;
        }
        auto const eq = s.find('=');
        if (eq == std::string_view::npos) {
            fail("expected 'Key = value' or a [Section]");
            return;
        }
        Field const f{.key = trim(s.substr(0, eq)), .value = trim(s.substr(eq + 1))};
        switch (section_) {
        case Section::none:
            fail("key before any [Section]");
            return;
        case Section::interface:
            interface_key(f);
            return;
        case Section::peer:
            peer_key(f);
            return;
        case Section::styx:
            styx_key(f);
            return;
        case Section::styx_peer:
            styx_peer_key(f);
            return;
        }
    }

    void header(std::string_view s)
    {
        if (s.back() != ']') {
            fail("unterminated [Section]");
            return;
        }
        std::string_view const name = trim(s.substr(1, s.size() - 2));
        seen_ = 0;
        if (iequals(name, "Interface")) {
            if (has_interface_) {
                fail("a second [Interface] section");
            }
            has_interface_ = true;
            section_ = Section::interface;
        } else if (iequals(name, "Peer")) {
            section_ = Section::peer;
            cfg_.peers.emplace_back();
            peer_lines_.push_back(line_);
        } else if (iequals(name, "StyxPeer")) {
            section_ = Section::styx_peer;
            styx_peers_.push_back(StyxPeer{.line = line_});
        } else if (iequals(name, "Styx")) {
            if (has_styx_) {
                fail("a second [Styx] section");
            }
            has_styx_ = true;
            section_ = Section::styx;
        } else {
            fail("unknown section (expected [Interface], [Peer], [Styx] or [StyxPeer])");
        }
    }

    // Marks `bit` as given in this section; false (and an error) if it was.
    bool once(u32 bit, std::string_view key)
    {
        if ((seen_ & bit) != 0) {
            fail(std::string(key) + " given twice in one section");
            return false;
        }
        seen_ |= bit;
        return true;
    }

    // Parses `value` into `out`; the error names `name` (the canonical key).
    template <typename T>
    void number(T& out, Field named, Range r)
    {
        auto const v = parse_number(named.value, r);
        if (!v) {
            fail(std::string(named.key) + " must be a number from " + std::to_string(r.min) +
                 " to " + std::to_string(r.max));
            return;
        }
        out = static_cast<T>(*v);
    }

    void interface_key(Field f)
    {
        auto const [key, value] = f;
        if (iequals(key, "PrivateKey")) {
            if (once(k_private_key, "PrivateKey") &&
                !decode_key(value, cfg_.private_key.mutable_bytes())) {
                cfg_.private_key.wipe();
                fail("PrivateKey must be a 32-byte key in base64 (44 characters)");
            }
            has_private_key_ = true;
        } else if (iequals(key, "ListenPort")) {
            if (once(k_listen_port, "ListenPort")) {
                number(cfg_.listen_port, {.key = "ListenPort", .value = value},
                       {.min = 1, .max = max_port});
            }
            has_listen_port_ = true;
        } else if (iequals(key, "FwMark")) {
            if (once(k_fwmark, "FwMark")) {
                if (iequals(value, "off")) {
                    cfg_.fwmark = 0;
                } else {
                    number(cfg_.fwmark, {.key = "FwMark", .value = value},
                           {.min = 0, .max = max_u32, .hex_ok = true});
                }
            }
        } else {
            fail("unknown key in [Interface]");
        }
    }

    void peer_key(Field f)
    {
        auto const [key, value] = f;
        PeerConfig& p = cfg_.peers.back();
        if (iequals(key, "PublicKey")) {
            if (once(k_public_key, "PublicKey") && !decode_key(value, p.public_key)) {
                fail("PublicKey must be a 32-byte key in base64 (44 characters)");
            }
        } else if (iequals(key, "PresharedKey")) {
            if (once(k_preshared_key, "PresharedKey") &&
                !decode_key(value, p.psk.mutable_bytes())) {
                p.psk.wipe();
                fail("PresharedKey must be a 32-byte key in base64 (44 characters)");
            }
        } else if (iequals(key, "AllowedIPs")) {
            allowed_ips(p, value);
        } else if (iequals(key, "Endpoint")) {
            if (once(k_endpoint, "Endpoint")) {
                p.endpoint = parse_endpoint(value);
                if (!p.endpoint) {
                    fail("Endpoint must be IPv4:port or [IPv6]:port (no host names)");
                }
            }
        } else if (iequals(key, "PersistentKeepalive")) {
            if (once(k_keepalive, "PersistentKeepalive")) {
                if (iequals(value, "off")) {
                    p.persistent_keepalive_s = 0;
                } else {
                    number(p.persistent_keepalive_s, {.key = "PersistentKeepalive", .value = value},
                           {.min = 0, .max = max_u16});
                }
            }
        } else {
            fail("unknown key in [Peer]");
        }
    }

    void allowed_ips(PeerConfig& p, std::string_view value)
    {
        while (!value.empty()) {
            auto const comma = value.find(',');
            std::string_view const item = trim(value.substr(0, comma));
            value = comma == std::string_view::npos ? std::string_view{} : value.substr(comma + 1);
            if (item.empty()) {
                if (comma == std::string_view::npos) {
                    break;
                }
                fail("AllowedIPs has an empty entry");
                return;
            }
            auto const prefix = session::IpPrefix::parse(item);
            if (!prefix) {
                fail("AllowedIPs entry is not an address/prefix");
                return;
            }
            p.allowed_ips.push_back(*prefix);
        }
    }

    void styx_key(Field f)
    {
        auto const [key, value] = f;
        if (iequals(key, "InterfaceName")) {
            if (once(k_interface_name, "InterfaceName")) {
                if (!valid_interface_name(value)) {
                    fail("InterfaceName must be 1 to 15 of A-Z a-z 0-9 - _ .");
                    return;
                }
                cfg_.interface_name = std::string(value);
            }
        } else if (iequals(key, "MTU")) {
            if (once(k_mtu, "MTU")) {
                number(cfg_.mtu, {.key = "MTU", .value = value}, {.min = min_mtu, .max = max_mtu});
            }
        } else if (iequals(key, "Workers")) {
            if (once(k_workers, "Workers")) {
                number(cfg_.workers, {.key = "Workers", .value = value},
                       {.min = 1, .max = max_workers});
            }
        } else if (iequals(key, "MaxPeers")) {
            if (once(k_max_peers, "MaxPeers")) {
                number(cfg_.max_peers, {.key = "MaxPeers", .value = value},
                       {.min = 1, .max = max_max_peers});
            }
        } else if (iequals(key, "PoolLarge")) {
            if (once(k_pool_large, "PoolLarge")) {
                number(cfg_.pool_large, {.key = "PoolLarge", .value = value},
                       {.min = min_pool_large, .max = max_pool_count});
            }
        } else if (iequals(key, "PoolSmall")) {
            if (once(k_pool_small, "PoolSmall")) {
                number(cfg_.pool_small, {.key = "PoolSmall", .value = value},
                       {.min = 1, .max = max_pool_count});
            }
        } else if (!styx_io_key(f)) {
            fail("unknown key in [Styx]");
        }
    }

    // Feature 4 §10's keys; false if `f` is none of them.
    bool styx_io_key(Field f)
    {
        if (iequals(f.key, "Offload")) {
            if (once(k_offload, "Offload")) {
                styx_offload(f.value);
            }
        } else if (iequals(f.key, "SocketRecvBuffer")) {
            if (once(k_socket_recv_buffer, "SocketRecvBuffer")) {
                byte_size(cfg_.socket_recv_buffer, f);
            }
        } else if (iequals(f.key, "SocketSendBuffer")) {
            if (once(k_socket_send_buffer, "SocketSendBuffer")) {
                byte_size(cfg_.socket_send_buffer, f);
            }
        } else {
            return false;
        }
        return true;
    }

    // Feature 4 §8.1: bytes, with an optional K or M suffix.
    void byte_size(u32& out, Field f)
    {
        u64 scale = 1;
        std::string_view v = f.value;
        if (!v.empty() &&
            (v.back() == 'K' || v.back() == 'k' || v.back() == 'M' || v.back() == 'm')) {
            scale = v.back() == 'K' || v.back() == 'k' ? kib : mib;
            v.remove_suffix(1);
        }
        auto const n = parse_number(v, {.min = 1, .max = max_socket_buffer});
        if (!n || *n * scale < min_socket_buffer || *n * scale > max_socket_buffer) {
            fail(std::string(f.key) + " must be 4K to 1024M bytes");
            return;
        }
        out = static_cast<u32>(*n * scale);
    }

    // Feature 4 §10, A1: auto probes the kernel's offloads; off keeps
    // single-datagram I/O.
    void styx_offload(std::string_view value)
    {
        if (iequals(value, "auto")) {
            cfg_.offload = true;
        } else if (iequals(value, "off")) {
            cfg_.offload = false;
        } else {
            fail("Offload must be auto or off");
        }
    }

    void styx_peer_mode(std::string_view value, lifecycle::Intent& out)
    {
        if (iequals(value, "on-demand")) {
            out = lifecycle::Intent::on_demand;
        } else if (iequals(value, "always-on")) {
            out = lifecycle::Intent::always_on;
        } else if (iequals(value, "disabled")) {
            out = lifecycle::Intent::disabled;
        } else {
            fail("Mode must be on-demand, always-on or disabled");
        }
    }

    void on_off(std::string_view value, bool& out, char const* error)
    {
        if (iequals(value, "on")) {
            out = true;
        } else if (iequals(value, "off")) {
            out = false;
        } else {
            fail(error);
        }
    }

    // Feature 6 §7.
    void path_mtu(std::string_view value, bool& out)
    {
        if (iequals(value, "auto")) {
            out = true;
        } else if (iequals(value, "off")) {
            out = false;
        } else {
            fail("PathMtu must be auto or off");
        }
    }

    // Feature 3 §10.1.
    void styx_peer_key(Field f)
    {
        auto const [key, value] = f;
        StyxPeer& sp = styx_peers_.back();
        if (iequals(key, "PublicKey")) {
            if (once(k_public_key, "PublicKey")) {
                if (!decode_key(value, sp.public_key)) {
                    fail("PublicKey must be a 32-byte key in base64 (44 characters)");
                }
                sp.has_public_key = true;
            }
        } else if (iequals(key, "Mode")) {
            if (once(k_mode, "Mode")) {
                styx_peer_mode(value, sp.intent);
            }
        } else if (iequals(key, "Roam")) {
            if (once(k_roam, "Roam")) {
                on_off(value, sp.roam, "Roam must be on or off");
            }
        } else if (iequals(key, "PathMtu")) {
            if (once(k_path_mtu, "PathMtu")) {
                path_mtu(value, sp.path_mtu);
            }
        } else if (iequals(key, "ProbeAfter")) {
            if (once(k_probe_after, "ProbeAfter")) {
                number(sp.probe_after_s, {.key = "ProbeAfter", .value = value},
                       {.min = 0, .max = max_u16});
            }
        } else {
            fail("unknown key in [StyxPeer]");
        }
    }

    // Each [StyxPeer] onto the [Peer] with its key.
    void apply_styx_peers()
    {
        std::vector<bool> done(cfg_.peers.size(), false);
        for (StyxPeer const& sp : styx_peers_) {
            line_ = sp.line;
            if (!sp.has_public_key) {
                fail("[StyxPeer] has no PublicKey");
                return;
            }
            usize i = 0;
            while (i < cfg_.peers.size() && cfg_.peers[i].public_key != sp.public_key) {
                ++i;
            }
            if (i == cfg_.peers.size()) {
                fail("[StyxPeer] matches no [Peer]");
                return;
            }
            if (done[i]) {
                fail("a second [StyxPeer] for one peer");
                return;
            }
            done[i] = true;
            cfg_.peers[i].intent = sp.intent;
            cfg_.peers[i].roam = sp.roam;
            cfg_.peers[i].probe_after_s = sp.probe_after_s;
            cfg_.peers[i].path_mtu = sp.path_mtu;
        }
    }

    void finish()
    {
        if (!has_interface_) {
            fail("no [Interface] section", false);
            return;
        }
        if (!has_private_key_) {
            fail("[Interface] has no PrivateKey", false);
            return;
        }
        if (!has_listen_port_) {
            fail("[Interface] has no ListenPort", false);
            return;
        }
        if (cfg_.peers.size() > cfg_.max_peers) {
            fail("more [Peer] sections than MaxPeers", false);
            return;
        }
        crypto::X25519PublicKey const own = crypto::x25519_public_key(cfg_.private_key);
        for (usize i = 0; i < cfg_.peers.size(); ++i) {
            line_ = peer_lines_[i];
            auto const& p = cfg_.peers[i];
            if (p.public_key == crypto::X25519PublicKey{}) {
                fail("[Peer] has no PublicKey");
                return;
            }
            if (p.public_key == own) {
                fail("[Peer] has the interface's own public key");
                return;
            }
            for (usize j = 0; j < i; ++j) {
                if (cfg_.peers[j].public_key == p.public_key) {
                    fail("[Peer] repeats an earlier peer's PublicKey");
                    return;
                }
            }
        }
        apply_styx_peers();
    }

    // 2^24 - 1: the pool's BufId slot field (rt::max_pool_slots).
    static constexpr u64 max_pool_count = (u64{1} << 24) - 1;

    EngineConfig cfg_;
    Section section_ = Section::none;
    u32 seen_ = 0;
    u32 line_ = 0;
    std::vector<u32> peer_lines_;
    struct StyxPeer {
        u32 line = 0;
        crypto::X25519PublicKey public_key{};
        bool has_public_key = false;
        lifecycle::Intent intent = lifecycle::Intent::on_demand;
        bool roam = true;
        u16 probe_after_s = lifecycle::default_probe_after_s;
        bool path_mtu = true;
    };
    std::vector<StyxPeer> styx_peers_;
    bool has_interface_ = false;
    bool has_styx_ = false;
    bool has_private_key_ = false;
    bool has_listen_port_ = false;
    bool failed_ = false;
    ConfigError error_;
};

} // namespace

std::expected<EngineConfig, ConfigError> parse_config(std::string_view text)
{
    return Parser{}.run(text);
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct POSIX types (uid_t, mode_t)
std::expected<void, ConfigError> check_config_file(uid_t owner, mode_t mode, uid_t required_owner)
{
    constexpr mode_t group_and_others = 077;
    if (owner != required_owner) {
        return std::unexpected(ConfigError{.line = 0,
                                           .message = "the file must be owned by uid " +
                                                      std::to_string(required_owner)});
    }
    if ((mode & group_and_others) != 0) {
        return std::unexpected(
            ConfigError{.line = 0,
                        .message = "the file must not be readable or writable by group or others "
                                   "(chmod 600)"});
    }
    return {};
}

std::expected<EngineConfig, ConfigError> InterimConfigFile::load()
{
    auto file = os::read_file(path_.c_str(), max_config_bytes);
    if (!file) {
        return std::unexpected(ConfigError{.line = 0,
                                           .message = std::string(file.error().call) + ": " +
                                                      os::describe(file.error())});
    }
    auto result = [&]() -> std::expected<EngineConfig, ConfigError> {
        if (auto ok = check_config_file(file->owner, file->mode, required_owner_); !ok) {
            return std::unexpected(std::move(ok.error()));
        }
        return parse_config(std::string_view(file->buffer.data(), file->size));
    }();
    // The buffer held the private key in base64: zero all of it.
    crypto::zeroize(std::as_writable_bytes(std::span(file->buffer)));
    return result;
}

} // namespace styx::engine
