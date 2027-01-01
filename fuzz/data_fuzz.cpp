// libFuzzer target for the data receive path through commit() (feature 1
// §10.5), with an oracle, not only "does not crash".
//
// Each input is used twice:
// 1. As a raw datagram for decrypt(). Unless it is a byte-exact copy of a
//    packet the sender produced, it must never authenticate (it carries no
//    valid tag), and a forged packet must leave the buffer and the replay
//    window unchanged (§6.1).
// 2. As an inner plaintext: the sender encrypts it under the live keypair and
//    the receiver decrypts and commits it. The plaintext the receiver sees is
//    the input plus the sender's zero padding (§1.5, decision 0005). The
//    commit must deliver exactly when that padded plaintext is an IPv4 or
//    IPv6 packet whose header length fits it (§1.5: the length is checked
//    against the decrypted length, padding included, as Linux and the
//    reference implementation do) and whose source is in 10.0.0.0/8 or
//    fd00::/8 (the allowed IPs, §6.1 step 12), and the delivered bytes must be
//    its prefix of the IP-declared length. Replaying the datagram must be
//    dropped.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/secret.hpp"
#include "styx/proto/constants.hpp"
#include "styx/proto/messages.hpp"
#include "styx/session/allowed_ips.hpp"
#include "styx/session/index_table.hpp"
#include "styx/session/noise.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/random.hpp"
#include "styx/session/rcu.hpp"
#include "styx/session/sessions.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace {

using namespace styx;
using namespace styx::session;

void check(bool ok)
{
    if (!ok) {
        __builtin_trap();
    }
}

constexpr PeerId peer0{0};
constexpr u32 mtu = 1420;
MonoTime const now{1000 * ns_per_s};

template <typename T>
T must(std::optional<T> v)
{
    check(v.has_value());
    return v ? *v : T{};
}

crypto::SecretKey32 key(u8 tag)
{
    std::array<u8, 32> k{};
    k.fill(tag);
    return crypto::SecretKey32{k};
}

// One sender and one receiver sharing a confirmed keypair, for the whole
// process (the replay window and counters carry over between inputs, as on a
// long-lived link).
struct Link {
    SystemRandom rng;
    IndexTable tx_idx{SessionTable::indices_needed(1), rng};
    IndexTable rx_idx{SessionTable::indices_needed(1), rng};
    std::unique_ptr<SessionTable> tx =
        SessionTable::create({.max_peers = 1, .keypair_slots = 8}, tx_idx).value();
    std::unique_ptr<SessionTable> rx =
        SessionTable::create({.max_peers = 1, .keypair_slots = 8}, rx_idx).value();
    u32 rx_index = must(rx_idx.allocate());

    Link()
    {
        std::array const allowed{must(IpPrefix::parse("10.0.0.0/8")),
                                 must(IpPrefix::parse("fd00::/8"))};
        check(rx->set_allowed_ips(peer0, allowed));
        u32 const it = must(tx_idx.allocate());
        check(tx->install(peer0,
                          Session{.send_key = key(1),
                                  .recv_key = key(2),
                                  .local_index = it,
                                  .remote_index = rx_index,
                                  .we_initiated = true},
                          now) != nullptr);
        check(rx->install(peer0,
                          Session{.send_key = key(2),
                                  .recv_key = key(1),
                                  .local_index = rx_index,
                                  .remote_index = it,
                                  .we_initiated = false},
                          now) != nullptr);
    }
};

usize be16(std::span<u8 const> b, usize off)
{
    return (usize{b[off]} << 8U) | b[off + 1];
}

// §1.5 and §6.1 step 12, written from the spec: what commit() must deliver.
struct Expect {
    bool deliver = false;
    usize length = 0;
};

// The first byte of each allowed prefix (10.0.0.0/8 and fd00::/8).
constexpr u8 allowed_v4_first = 10;
constexpr u8 allowed_v6_first = 0xfd;
constexpr unsigned version_v4 = 4;
constexpr unsigned version_v6 = 6;

Expect oracle(std::span<u8 const> p)
{
    using namespace proto::layout;
    if (p.empty()) {
        return {};
    }
    unsigned const version = p[0] >> 4U;
    // IHL at least 5 since 0057 (Wire.3d InnerIpv4).
    constexpr unsigned min_ihl = 5;
    constexpr unsigned ihl_mask = 0x0F;
    if (version == version_v4 && p.size() >= ipv4_header_size && (p[0] & ihl_mask) >= min_ihl) {
        usize const total = be16(p, ipv4_total_length);
        if (total >= ipv4_header_size && total <= p.size() && p[ipv4_source] == allowed_v4_first) {
            return {.deliver = true, .length = total};
        }
    }
    if (version == version_v6 && p.size() >= ipv6_header_size) {
        usize const total = ipv6_header_size + be16(p, ipv6_payload_length);
        if (total <= p.size() && p[ipv6_source] == allowed_v6_first) {
            return {.deliver = true, .length = total};
        }
    }
    return {};
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size)
{
    static RcuThread const rcu;
    static Link link;
    std::span<u8 const> const in{data, size};
    RcuReadLock const lock;

    // 1. Raw datagram: never authenticates; a failure changes nothing.
    {
        std::vector<u8> d(in.begin(), in.end());
        if (d.size() >= 8) {
            // Half the time, aim it at the live keypair so it reaches the AEAD.
            if ((d.size() & 1U) == 0) {
                for (usize b = 0; b < 4; ++b) {
                    d[4 + b] = static_cast<u8>(link.rx_index >> (8U * b));
                }
            }
        }
        auto const before = d;
        auto const r = link.rx->decrypt(d, now);
        check(!r.has_value()); // no valid tag without the key
        check(d == before);
    }

    // 2. As an authenticated inner plaintext.
    if (size > mtu) {
        return 0;
    }
    std::vector<u8> buf(SessionTable::tx_buffer_size(size), 0);
    std::ranges::copy(in, buf.begin() + proto::data_header_size);
    TxPacket pkt{.buffer = buf, .inner_len = static_cast<u32>(size)};
    check(link.tx->encrypt(peer0, std::span{&pkt, 1}, mtu, now).status == SendStatus::ok);
    auto const wire = std::span{buf}.first(pkt.wire_len);
    std::vector<u8> const copy(wire.begin(), wire.end());

    auto const r = link.rx->decrypt(wire, now);
    check(r.has_value());
    auto const c = link.rx->commit(*r, now);
    check(c.authenticated);
    // What the receiver decrypts: the input and the sender's zero padding.
    std::vector<u8> padded(in.begin(), in.end());
    padded.resize(pkt.wire_len - proto::data_header_size - 16, 0);
    auto const e = oracle(padded);
    if (size == 0) {
        check(c.kind == CommitKind::keepalive);
    } else if (in[0] == proto::ctl_marker) { // Feature 6 §5
        check(c.kind == CommitKind::control);
        check(std::ranges::equal(c.packet, padded));
    } else if (e.deliver) {
        check(c.kind == CommitKind::deliver);
        check(c.packet.size() == e.length);
        check(std::ranges::equal(c.packet, std::span{padded}.first(e.length)));
    } else {
        check(c.kind == CommitKind::drop);
        check(c.reason == RxDrop::bad_inner_packet || c.reason == RxDrop::not_allowed);
    }

    // The same datagram again is a replay (step 5 rejects it before the AEAD).
    std::vector<u8> again = copy;
    auto const r2 = link.rx->decrypt(again, now);
    check(!r2.has_value() && r2.error() == RxDrop::replay);
    return 0;
}
