// Feature 5 E1: the null AEAD of the fault-point copy of styx::session.
#include "styx/session/inject.hpp"
#include "styx/session/sessions.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/secret.hpp"
#include "styx/proto/constants.hpp"
#include "styx/session/allowed_ips.hpp"
#include "styx/session/keypair.hpp"
#include "styx/session/noise.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/rcu.hpp"

#include "test_support.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <memory>
#include <span>
#include <vector>

namespace styx::session {
namespace {

constexpr PeerId peer0{0};
constexpr u32 mtu = 1420;
MonoTime const t0{1000 * ns_per_s};

crypto::SecretKey32 key(u8 tag)
{
    std::array<u8, 32> k{};
    k.fill(tag);
    return crypto::SecretKey32{k};
}

struct Side {
    Side()
        : idx(SessionTable::indices_needed(1))
        , table(SessionTable::create({.max_peers = 1}, idx.table).value())
    {
        auto const all = IpPrefix::parse("0.0.0.0/0");
        if (all.has_value()) {
            EXPECT_TRUE(table->set_allowed_ips(peer0, std::span(&*all, 1)));
        } else {
            ADD_FAILURE() << "0.0.0.0/0 did not parse";
        }
    }
    test::TestIndices idx;
    std::unique_ptr<SessionTable> table;
};

struct NullAead {
    NullAead() { null_aead = true; }
    ~NullAead() { null_aead = false; }
    NullAead(NullAead const&) = delete;
    NullAead& operator=(NullAead const&) = delete;
    NullAead(NullAead&&) = delete;
    NullAead& operator=(NullAead&&) = delete;
};

TEST(NullAeadTest, PlaintextOnTheWireZeroTagAndForgedTagRefused)
{
    RcuThread const rcu;
    NullAead const on;
    Side a;
    Side b;
    u32 const ia = test::must(a.idx.table.allocate());
    u32 const ib = test::must(b.idx.table.allocate());
    ASSERT_NE(a.table->install(peer0,
                               Session{.send_key = key(1),
                                       .recv_key = key(2),
                                       .local_index = ia,
                                       .remote_index = ib,
                                       .we_initiated = true},
                               t0),
              nullptr);
    ASSERT_NE(b.table->install(peer0,
                               Session{.send_key = key(2),
                                       .recv_key = key(1),
                                       .local_index = ib,
                                       .remote_index = ia,
                                       .we_initiated = false},
                               t0),
              nullptr);

    std::vector<u8> inner(64, 0x5A);
    inner[0] = 0x45;
    inner[2] = 0;
    inner[3] = 64;
    inner[12] = 10;
    std::vector<u8> buf(SessionTable::tx_buffer_size(inner.size()), 0xFF);
    std::ranges::copy(inner, buf.begin() + proto::data_header_size);
    TxPacket pkt{.buffer = buf, .inner_len = static_cast<u32>(inner.size()), .wire_len = 0};

    RcuReadLock const lock;
    ASSERT_EQ(a.table->encrypt(peer0, std::span(&pkt, 1), mtu, t0).status, SendStatus::ok);
    auto const wire = std::span(buf).first(pkt.wire_len);
    EXPECT_TRUE(std::ranges::equal(wire.subspan(proto::data_header_size, inner.size()), inner));
    EXPECT_TRUE(std::ranges::all_of(wire.last(16), [](u8 x) { return x == 0; }));

    auto forged = std::vector<u8>(wire.begin(), wire.end());
    forged.back() = 1;
    EXPECT_EQ(b.table->decrypt(forged, t0).error(), RxDrop::auth_failed);

    auto rx = b.table->decrypt(wire, t0);
    ASSERT_TRUE(rx.has_value());
    auto const c = b.table->commit(*rx, t0);
    ASSERT_EQ(c.kind, CommitKind::deliver);
    EXPECT_TRUE(std::ranges::equal(c.packet, inner));
}

} // namespace
} // namespace styx::session
