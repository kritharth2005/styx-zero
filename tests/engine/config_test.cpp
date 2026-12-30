// Feature 2 §9.1: the interim config file parser and its file checks.

#include "styx/engine/config.hpp"
#include "styx/engine/interim_config.hpp"

#include "styx/core/types.hpp"
#include "styx/crypto/secret.hpp"
#include "styx/crypto/x25519.hpp"
#include "styx/lifecycle/automaton.hpp"

#include <gtest/gtest.h>

#include <netinet/in.h>
#include <stdlib.h> // NOLINT(modernize-deprecated-headers): mkstemp is POSIX
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <array>
#include <cstdio>
#include <cstdlib>
#include <ios>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace styx::engine {
namespace {

std::string base64(std::span<u8 const, 32> key)
{
    constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    u32 acc = 0;
    int bits = 0;
    for (u8 const b : key) {
        acc = (acc << 8U) | b;
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            out += alphabet.at((acc >> static_cast<u32>(bits)) & 63U);
        }
    }
    out += alphabet.at((acc << static_cast<u32>(6 - bits)) & 63U);
    out += '=';
    return out;
}

std::array<u8, 32> key_bytes(u8 seed)
{
    std::array<u8, 32> k{};
    for (usize i = 0; i < k.size(); ++i) {
        k.at(i) = static_cast<u8>(seed + (i * 7));
    }
    return k;
}

std::string public_of(u8 seed)
{
    crypto::SecretKey32 const priv(key_bytes(seed));
    return base64(crypto::x25519_public_key(priv));
}

// Test fixture: the keys are plain data for the tests to read.
// NOLINTBEGIN(*-non-private-member-variables-in-classes)
class InterimConfig : public ::testing::Test {
protected:
    std::string const priv1 = base64(key_bytes(1));
    std::string const pub2 = public_of(2);
    std::string const pub3 = public_of(3);
    std::string const psk = base64(key_bytes(9));

    [[nodiscard]] std::string minimal() const
    {
        return "[Interface]\nPrivateKey = " + priv1 + "\nListenPort = 51820\n";
    }
};
// NOLINTEND(*-non-private-member-variables-in-classes)

// The parse error for `text`, which must not parse.
ConfigError error_of(std::string const& text)
{
    auto r = parse_config(text);
    EXPECT_FALSE(r.has_value()) << text;
    return r ? ConfigError{} : r.error();
}

TEST_F(InterimConfig, ParsesAFullConfig)
{
    std::string const text = "# a comment line\n"
                             "[Interface]\n"
                             "PrivateKey = " +
                             priv1 +
                             "\n"
                             "listenport=51999   ; lower case and a trailing comment\n"
                             "FwMark = 0x1234\n"
                             "\n"
                             "[Peer]\n"
                             "PublicKey = " +
                             pub2 + "\nPresharedKey = " + psk +
                             "\n"
                             "AllowedIPs = 10.8.0.2/32, fd00:8::2/128\n"
                             "AllowedIPs = 10.9.0.0/16\n"
                             "Endpoint = 192.0.2.1:51820\n"
                             "PersistentKeepalive = 25\n"
                             "[peer]\r\n"
                             "PublicKey = " +
                             pub3 +
                             "\r\n"
                             "Endpoint = [2001:db8::1]:4500\r\n"
                             "[Styx]\n"
                             "InterfaceName = styx7\n"
                             "MTU = 1380\n"
                             "Workers = 4\n"
                             "MaxPeers = 8\n"
                             "PoolLarge = 16\n"
                             "PoolSmall = 512\n"
                             "Offload = off\n"
                             "SocketRecvBuffer = 8M\n"
                             "SocketSendBuffer = 512K\n";
    auto const r = parse_config(text);
    ASSERT_TRUE(r.has_value()) << r.error().line << ": " << r.error().message;
    auto const& c = *r;
    EXPECT_EQ(base64(c.private_key.bytes()), priv1);
    EXPECT_EQ(c.listen_port, 51999);
    EXPECT_EQ(c.fwmark, 0x1234U);
    ASSERT_EQ(c.peers.size(), 2U);
    auto const& p = c.peers[0];
    EXPECT_EQ(base64(p.public_key), pub2);
    EXPECT_EQ(base64(p.psk.bytes()), psk);
    ASSERT_EQ(p.allowed_ips.size(), 3U);
    EXPECT_EQ(p.allowed_ips[1].bits, 128);
    EXPECT_EQ(p.allowed_ips[2].bits, 16);
    ASSERT_TRUE(p.endpoint.has_value());
    sockaddr_in6 const pe = p.endpoint.value_or(sockaddr_in6{});
    EXPECT_EQ(ntohs(pe.sin6_port), 51820);
    EXPECT_TRUE(IN6_IS_ADDR_V4MAPPED(&pe.sin6_addr));
    EXPECT_EQ(pe.sin6_addr.s6_addr[12], 192);
    EXPECT_EQ(pe.sin6_addr.s6_addr[15], 1);
    EXPECT_EQ(p.persistent_keepalive_s, 25);
    auto const& q = c.peers[1];
    EXPECT_EQ(base64(q.psk.bytes()), base64(std::array<u8, 32>{})) << "no PSK: zeros";
    ASSERT_TRUE(q.endpoint.has_value());
    sockaddr_in6 const qe = q.endpoint.value_or(sockaddr_in6{});
    EXPECT_FALSE(IN6_IS_ADDR_V4MAPPED(&qe.sin6_addr));
    EXPECT_EQ(ntohs(qe.sin6_port), 4500);
    EXPECT_EQ(q.persistent_keepalive_s, 0);
    EXPECT_EQ(c.interface_name, "styx7");
    EXPECT_EQ(c.mtu, 1380U);
    EXPECT_EQ(c.workers, 4U);
    EXPECT_EQ(c.max_peers, 8U);
    EXPECT_EQ(c.pool_large, 16U);
    EXPECT_EQ(c.pool_small, 512U);
    EXPECT_FALSE(c.offload);
    EXPECT_EQ(c.socket_recv_buffer, 8U << 20);
    EXPECT_EQ(c.socket_send_buffer, 512U << 10);
}

TEST_F(InterimConfig, StyxSectionIsOptionalWithDefaults)
{
    auto const r = parse_config(minimal());
    ASSERT_TRUE(r.has_value());
    EXPECT_EQ(r->interface_name, "styx0");
    EXPECT_EQ(r->mtu, 1420U);
    EXPECT_EQ(r->workers, 1U);
    EXPECT_EQ(r->max_peers, 64U);
    EXPECT_EQ(r->pool_large, 256U);
    EXPECT_EQ(r->pool_small, 1024U);
    EXPECT_EQ(r->socket_recv_buffer, 4U << 20);
    EXPECT_EQ(r->socket_send_buffer, 4U << 20);
    EXPECT_TRUE(r->offload) << "Feature 4 A1: offloads on unless Offload = off";
    EXPECT_TRUE(r->peers.empty());
}

TEST_F(InterimConfig, RejectsWithTheLineAndNeverTheValue)
{
    struct Case {
        Case(std::string t, u32 l, std::string_view s)
            : text(std::move(t))
            , line(l)
            , says(s)
        {
        }
        std::string text;
        u32 line;
        std::string_view says;
    };
    std::string const peer = "[Peer]\nPublicKey = " + pub2 + "\n";
    std::vector<Case> const cases = {
        {"ListenPort = 1\n", 1, "before any [Section]"},
        {minimal() + "Bogus = 1\n", 4, "unknown key in [Interface]"},
        {minimal() + "[Wat]\n", 4, "unknown section"},
        {minimal() + "ListenPort = 2\n", 4, "ListenPort given twice"},
        {minimal() + "[Interface]\n", 4, "a second [Interface]"},
        {minimal() + "[Styx]\n[Styx]\n", 5, "a second [Styx]"},
        {minimal() + "[Styx]\nOffload = on\n", 5, "Offload must be auto or off"},
        {minimal() + "[Styx]\nOffload = off\nOffload = auto\n", 6, "Offload given twice"},
        {minimal() + "[Styx]\nPoolLarge = 15\n", 5, "PoolLarge must be a number from 16"},
        {minimal() + "[Styx]\nSocketRecvBuffer = 4G\n", 5, "SocketRecvBuffer must be"},
        {minimal() + "[Styx]\nSocketSendBuffer = 1K\n", 5, "SocketSendBuffer must be"},
        {minimal() + "[Styx]\nSocketRecvBuffer = 2048M\n", 5, "SocketRecvBuffer must be"},
        {minimal() + "[Styx\n", 4, "unterminated"},
        {minimal() + "just words\n", 4, "expected 'Key = value'"},
        {"[Interface]\nPrivateKey = " + priv1.substr(1) + "\nListenPort = 1\n", 2, "PrivateKey"},
        {"[Interface]\nPrivateKey = " + priv1.substr(0, 42) + "!=\nListenPort = 1\n", 2,
         "PrivateKey"},
        // A non-zero value in the two unused bits: not canonical base64.
        {"[Interface]\nPrivateKey = " + priv1.substr(0, 42) + "B=\nListenPort = 1\n", 2,
         "PrivateKey"},
        {"[Interface]\nPrivateKey = " + priv1 + "\nListenPort = 0\n", 3, "ListenPort must be"},
        {"[Interface]\nPrivateKey = " + priv1 + "\nListenPort = 65536\n", 3, "ListenPort must be"},
        {"[Interface]\nPrivateKey = " + priv1 + "\nListenPort = 12x\n", 3, "ListenPort must be"},
        {minimal() + peer + "Endpoint = vpn.example.com:51820\n", 6, "Endpoint"},
        {minimal() + peer + "Endpoint = 192.0.2.1\n", 6, "Endpoint"},
        {minimal() + peer + "Endpoint = [2001:db8::1:4500\n", 6, "Endpoint"},
        {minimal() + peer + "AllowedIPs = 10.0.0.0/33\n", 6, "AllowedIPs"},
        {minimal() + peer + "AllowedIPs = 10.0.0.1/32,,10.0.0.2/32\n", 6, "AllowedIPs"},
        {minimal() + peer + "PersistentKeepalive = 70000\n", 6, "PersistentKeepalive"},
        {minimal() + peer + "Bogus = 1\n", 6, "unknown key in [Peer]"},
        {minimal() + "[Peer]\nAllowedIPs = 10.0.0.1/32\n", 4, "no PublicKey"},
        {minimal() + peer + peer, 6, "repeats an earlier peer"},
        {minimal() + "[Peer]\nPublicKey = " + public_of(1) + "\n", 4, "own public key"},
        {minimal() + peer + "[Peer]\nPublicKey = " + pub3 + "\n[Styx]\nMaxPeers = 1\n", 0,
         "more [Peer] sections than MaxPeers"},
        {minimal() + "[Styx]\nMTU = 575\n", 5, "MTU must be"},
        {minimal() + "[Styx]\nMTU = 1746\n", 5, "MTU must be"},
        {minimal() + "[Styx]\nWorkers = 0\n", 5, "Workers must be"},
        {minimal() + "[Styx]\nWorkers = 65\n", 5, "Workers must be"},
        {minimal() + "[Styx]\nInterfaceName = sixteen-chars-xx\n", 5, "InterfaceName"},
        {minimal() + "[Styx]\nInterfaceName = bad/name\n", 5, "InterfaceName"},
        {minimal() + "[Styx]\nPoolSmall = 0\n", 5, "PoolSmall must be"},
        {minimal() + "[Styx]\nBogus = 0\n", 5, "unknown key in [Styx]"},
        {"[Interface]\nListenPort = 1\n", 0, "no PrivateKey"},
        {"[Interface]\nPrivateKey = " + priv1 + "\n", 0, "no ListenPort"},
        {"", 0, "no [Interface]"},
    };
    for (auto const& c : cases) {
        ConfigError const e = error_of(c.text);
        EXPECT_EQ(e.line, c.line) << c.text << "\n-> " << e.message;
        EXPECT_NE(e.message.find(c.says), std::string::npos) << c.text << "\n-> " << e.message;
        // No key or other value ever appears in an error.
        for (std::string const& secret : {priv1, pub2, pub3, priv1.substr(0, 20)}) {
            EXPECT_EQ(e.message.find(secret), std::string::npos) << e.message;
        }
    }
}

// Feature 3 §10.1: [StyxPeer] sets a peer's mode, roaming and probe; a
// peer without one keeps the defaults (on-demand, roaming on, 30 s).
TEST_F(InterimConfig, StyxPeerSetsModeRoamAndProbe)
{
    std::string const text = minimal() + "[Peer]\nPublicKey = " + pub2 +
                             "\n[Peer]\nPublicKey = " + pub3 + "\n[StyxPeer]\nPublicKey = " + pub3 +
                             "\nMode = always-on\nRoam = off\nProbeAfter = 0\nPathMtu = off\n"
                             "[styxpeer] ; any case, as wg(8)\npublickey = " +
                             pub2 + "\nmode = Disabled\n";
    auto const r = parse_config(text);
    ASSERT_TRUE(r.has_value()) << r.error().message;
    ASSERT_EQ(r->peers.size(), 2U);
    EXPECT_EQ(r->peers[0].intent, lifecycle::Intent::disabled);
    EXPECT_TRUE(r->peers[0].roam);
    EXPECT_EQ(r->peers[0].probe_after_s, 30);
    EXPECT_EQ(r->peers[1].intent, lifecycle::Intent::always_on);
    EXPECT_FALSE(r->peers[1].roam);
    EXPECT_EQ(r->peers[1].probe_after_s, 0);
    EXPECT_FALSE(r->peers[1].path_mtu);
    EXPECT_TRUE(r->peers[0].path_mtu);

    auto const plain = parse_config(minimal() + "[Peer]\nPublicKey = " + pub2 + "\n");
    ASSERT_TRUE(plain.has_value());
    EXPECT_EQ(plain->peers[0].intent, lifecycle::Intent::on_demand);
    EXPECT_TRUE(plain->peers[0].roam);
    EXPECT_EQ(plain->peers[0].probe_after_s, 30);
}

// A [StyxPeer] may come before its [Peer]; the match is by key.
TEST_F(InterimConfig, StyxPeerMayPrecedeItsPeer)
{
    auto const r =
        parse_config(minimal() + "[StyxPeer]\nPublicKey = " + pub2 +
                     "\nMode = on-demand\nProbeAfter = 45\n[Peer]\nPublicKey = " + pub2 + "\n");
    ASSERT_TRUE(r.has_value()) << r.error().message;
    EXPECT_EQ(r->peers[0].probe_after_s, 45);
}

// Unknown keys, a key with no [Peer], two sections for one peer and bad
// values are errors (exit 2), named by line and never by value.
TEST_F(InterimConfig, StyxPeerErrors)
{
    std::string const peer = "[Peer]\nPublicKey = " + pub2 + "\n";
    std::string const sp = "[StyxPeer]\nPublicKey = " + pub2 + "\n";
    struct Case {
        Case(std::string t, u32 l, std::string_view s)
            : text(std::move(t))
            , line(l)
            , says(s)
        {
        }
        std::string text;
        u32 line;
        std::string_view says;
    };
    std::vector<Case> const cases = {
        {minimal() + peer + sp + "Bogus = 1\n", 8, "unknown key in [StyxPeer]"},
        {minimal() + peer + sp + "Mode = sometimes\n", 8,
         "Mode must be on-demand, always-on or disabled"},
        {minimal() + peer + sp + "Roam = maybe\n", 8, "Roam must be on or off"},
        {minimal() + peer + sp + "PathMtu = on\n", 8, "PathMtu must be auto or off"},
        {minimal() + peer + sp + "ProbeAfter = 70000\n", 8, "ProbeAfter must be"},
        {minimal() + peer + sp + "Mode = always-on\nMode = disabled\n", 9, "Mode given twice"},
        {minimal() + peer + "[StyxPeer]\nMode = always-on\n", 6, "[StyxPeer] has no PublicKey"},
        {minimal() + peer + "[StyxPeer]\nPublicKey = " + pub3 + "\n", 6,
         "[StyxPeer] matches no [Peer]"},
        {minimal() + peer + sp + sp, 8, "a second [StyxPeer] for one peer"},
        {minimal() + peer + "[StyxPeer]\nPublicKey = x\n", 7, "PublicKey must be"},
    };
    for (auto const& c : cases) {
        ConfigError const e = error_of(c.text);
        EXPECT_EQ(e.line, c.line) << c.text << "\n-> " << e.message;
        EXPECT_NE(e.message.find(c.says), std::string::npos) << c.text << "\n-> " << e.message;
        for (std::string const& secret : {priv1, pub2, pub3}) {
            EXPECT_EQ(e.message.find(secret), std::string::npos) << e.message;
        }
    }
}

TEST_F(InterimConfig, FileMustBeRootsAndPrivate)
{
    EXPECT_TRUE(check_config_file(0, 0600, 0).has_value());
    EXPECT_TRUE(check_config_file(0, 0400, 0).has_value());
    EXPECT_FALSE(check_config_file(1000, 0600, 0).has_value());
    for (mode_t const m : {0640U, 0604U, 0660U, 0602U, 0610U, 0601U}) {
        auto const r = check_config_file(0, m, 0);
        ASSERT_FALSE(r.has_value()) << std::oct << m;
        EXPECT_NE(r.error().message.find("group or others"), std::string::npos);
    }
}

TEST_F(InterimConfig, LoadsAFileAndChecksItsMode)
{
    char tmpl[] = "/tmp/styx-config-XXXXXX"; // NOLINT(*-avoid-c-arrays): mkstemp's API
    int const fd = ::mkstemp(&tmpl[0]);
    ASSERT_GE(fd, 0);
    std::string const path(&tmpl[0]);
    std::string const text = minimal();
    ASSERT_EQ(::write(fd, text.data(), text.size()), static_cast<ssize_t>(text.size()));
    ::close(fd);
    ASSERT_EQ(::chmod(path.c_str(), 0600), 0);

    InterimConfigFile own(path, ::getuid());
    auto const ok = own.load();
    ASSERT_TRUE(ok.has_value()) << ok.error().message;
    EXPECT_EQ(ok->listen_port, 51820);

    if (::getuid() != 0) {
        InterimConfigFile roots(path, 0);
        auto const r = roots.load();
        ASSERT_FALSE(r.has_value());
        EXPECT_NE(r.error().message.find("owned by uid 0"), std::string::npos);
    }

    ASSERT_EQ(::chmod(path.c_str(), 0644), 0);
    auto const loose = own.load();
    ASSERT_FALSE(loose.has_value());
    EXPECT_NE(loose.error().message.find("group or others"), std::string::npos);

    InterimConfigFile missing(path + ".missing", ::getuid());
    auto const none = missing.load();
    ASSERT_FALSE(none.has_value());
    EXPECT_NE(none.error().message.find("open"), std::string::npos);
    ::unlink(path.c_str());
}

} // namespace
} // namespace styx::engine
