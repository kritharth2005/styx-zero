// The generated validators and the views over them (feature 1 §1, M2):
// golden messages are accepted with the right fields; every wrong length and
// every non-zero reserved header byte is rejected (M2's done-when).
#include "styx/proto/messages.hpp"

#include "styx/core/types.hpp"
#include "styx/proto/constants.hpp"

#include "../crypto/test_hex.hpp"
#include "handshake_cookie.hpp"
#include "handshake_psk_zero.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <functional>
#include <span>
#include <vector>

namespace styx::proto {
namespace {

using test::hex;
namespace hz = vectors::handshake_psk_zero;
namespace hc = vectors::handshake_cookie;

using Parser = std::function<bool(std::span<u8 const>)>;

template <typename View>
Parser parser()
{
    return [](std::span<u8 const> b) {
        return View::parse(b).has_value();
    };
}

struct Kind {
    char const* name;
    MessageType type;
    usize size;
    std::vector<u8> golden;
    Parser parse;
};

std::vector<Kind> handshake_kinds()
{
    return {
        {.name = "initiation",
         .type = MessageType::initiation,
         .size = initiation_size,
         .golden = hex(hz::initiation__message),
         .parse = parser<InitiationView>()},
        {.name = "response",
         .type = MessageType::response,
         .size = response_size,
         .golden = hex(hz::response__message),
         .parse = parser<ResponseView>()},
        {.name = "cookie_reply",
         .type = MessageType::cookie_reply,
         .size = cookie_reply_size,
         .golden = hex(hc::cookie_reply__message),
         .parse = parser<CookieReplyView>()},
    };
}

TEST(MessagesTest, GoldenHandshakeMessagesParseWithTheirFields)
{
    auto const m1 = hex(hz::initiation__message);
    auto const v1 = InitiationView::parse(m1);
    ASSERT_TRUE(v1.has_value());
    EXPECT_EQ(v1->sender_index(), hz::initiation__sender_index);
    EXPECT_TRUE(std::ranges::equal(v1->unencrypted_ephemeral(),
                                   hex(hz::initiation__initiator_ephemeral_public)));
    EXPECT_TRUE(std::ranges::equal(v1->mac1(), hex(hz::initiation__mac1)));
    EXPECT_TRUE(std::ranges::equal(v1->mac2(), hex(hz::initiation__mac2)));

    auto const m2 = hex(hz::response__message);
    auto const v2 = ResponseView::parse(m2);
    ASSERT_TRUE(v2.has_value());
    EXPECT_EQ(v2->sender_index(), hz::response__sender_index);
    EXPECT_EQ(v2->receiver_index(), hz::response__receiver_index);
    EXPECT_TRUE(std::ranges::equal(v2->unencrypted_ephemeral(),
                                   hex(hz::response__responder_ephemeral_public)));
    EXPECT_TRUE(std::ranges::equal(v2->mac1(), hex(hz::response__mac1)));

    auto const m3 = hex(hc::cookie_reply__message);
    auto const v3 = CookieReplyView::parse(m3);
    ASSERT_TRUE(v3.has_value());
    EXPECT_EQ(v3->receiver_index(), hc::initiation_without_cookie__sender_index);
    EXPECT_TRUE(std::ranges::equal(v3->nonce(), hex(hc::cookie_reply__nonce)));
}

TEST(MessagesTest, GoldenDataPacketsParseWithTheirFields)
{
    ASSERT_GT(hz::data.size(), 0U);
    for (auto const& p : hz::data) {
        auto const m = hex(p.message);
        auto const v = DataView::parse(m);
        ASSERT_TRUE(v.has_value()) << p.note;
        EXPECT_EQ(v->receiver_index(), p.receiver_index);
        EXPECT_EQ(v->counter(), p.counter);
        EXPECT_EQ(v->ciphertext().size(), m.size() - data_header_size);
        EXPECT_EQ(classify(m), MessageType::data);
    }
}

// Every length other than the exact one is rejected: truncations of the
// golden message, and the golden message followed by extra bytes.
TEST(MessagesTest, HandshakeMessagesRejectEveryWrongLength)
{
    for (auto const& k : handshake_kinds()) {
        ASSERT_TRUE(k.parse(k.golden)) << k.name;
        for (usize len = 0; len <= 400; ++len) {
            if (len == k.size) {
                continue;
            }
            std::vector<u8> m = k.golden;
            m.resize(len, 0);
            EXPECT_FALSE(k.parse(m)) << k.name << " accepted length " << len;
        }
    }
}

// §1.1: the whole header word is compared. Bytes 1..3 must be zero and byte
// 0 must be this message's type.
TEST(MessagesTest, EveryNonZeroReservedHeaderByteIsRejected)
{
    std::vector<u8> const data = hex(hz::data[0].message);
    auto kinds = handshake_kinds();
    kinds.push_back({.name = "data",
                     .type = MessageType::data,
                     .size = 0,
                     .golden = data,
                     .parse = parser<DataView>()});
    for (auto const& k : kinds) {
        for (usize byte = 1; byte < 4; ++byte) {
            for (unsigned v = 1; v <= 255; ++v) {
                auto m = k.golden;
                m[byte] = static_cast<u8>(v);
                EXPECT_FALSE(k.parse(m)) << k.name << " byte " << byte << " = " << v;
                EXPECT_FALSE(classify(m).has_value()) << k.name << " byte " << byte << " = " << v;
            }
        }
        for (unsigned v = 0; v <= 255; ++v) {
            if (v == static_cast<unsigned>(k.type)) {
                continue;
            }
            auto m = k.golden;
            m[0] = static_cast<u8>(v);
            EXPECT_FALSE(k.parse(m)) << k.name << " type byte = " << v;
        }
    }
}

// A message of one type is never accepted as another, even at the right length.
TEST(MessagesTest, TypeConfusionIsRejected)
{
    auto const kinds = handshake_kinds();
    for (auto const& from : kinds) {
        for (auto const& to : kinds) {
            if (from.type == to.type) {
                continue;
            }
            auto m = from.golden;
            m.resize(to.size, 0);
            EXPECT_FALSE(to.parse(m)) << from.name << " parsed as " << to.name;
        }
        auto m = from.golden;
        if (m.size() >= data_min_size) {
            EXPECT_FALSE(DataView::parse(m).has_value()) << from.name << " parsed as data";
        }
    }
}

// Decision 0005: any length >= 32 with a type 4 header is a data message;
// anything shorter is not.
TEST(MessagesTest, DataAcceptsExactlyLengthsFrom32)
{
    for (usize len = 0; len <= 2048; ++len) {
        std::vector<u8> m(len, 0xA5);
        if (len >= 4) {
            m[0] = 4;
            m[1] = m[2] = m[3] = 0;
        }
        EXPECT_EQ(DataView::parse(m).has_value(), len >= data_min_size) << "length " << len;
    }
}

TEST(MessagesTest, ClassifyRoutesOnTheWholeHeaderWord)
{
    for (unsigned t = 0; t <= 255; ++t) {
        std::vector<u8> m = {static_cast<u8>(t), 0, 0, 0, 0xFF};
        auto const r = classify(m);
        if (t >= 1 && t <= 4) {
            ASSERT_TRUE(r.has_value()) << t;
            EXPECT_EQ(static_cast<unsigned>(*r), t);
        } else {
            EXPECT_FALSE(r.has_value()) << t;
        }
    }
    for (usize len = 0; len < 4; ++len) {
        std::vector<u8> m(len, 0);
        if (len > 0) {
            m[0] = 1;
        }
        EXPECT_FALSE(classify(m).has_value()) << "length " << len;
    }
}

// §1.5: the golden inner packets parse, padded or not, with the length
// from their IP header and the source at its offset.
TEST(InnerPacketTest, GoldenInnerPacketsParseThroughThePadding)
{
    int checked = 0;
    for (auto const& d : hz::data) {
        auto const inner = hex(d.inner_packet);
        if (inner.empty()) {
            continue; // keepalive: handled before the inner parse
        }
        std::vector<u8> plaintext = inner;
        plaintext.resize(static_cast<usize>(d.padded_plaintext_length), 0);
        auto const v = InnerPacketView::parse(plaintext);
        ASSERT_TRUE(v.has_value()) << d.note;
        EXPECT_EQ(v->packet().size(), inner.size()) << d.note;
        EXPECT_EQ(v->packet().data(), plaintext.data());
        bool const is_v4 = (inner[0] >> 4U) == 4;
        EXPECT_EQ(v->family(), is_v4 ? IpFamily::v4 : IpFamily::v6);
        EXPECT_EQ(v->source().data(), std::span{plaintext}.subspan(is_v4 ? 12 : 8).data());
        EXPECT_EQ(v->source().size(), is_v4 ? 4U : 16U);
        ++checked;
    }
    EXPECT_EQ(checked, 4);
}

// An IPv4 or IPv6 header shape in a zero-filled plaintext, truncated to
// `plaintext_len` (at least 1).
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): (IP length field, buffer size) everywhere
std::vector<u8> ipv4(usize total_length, usize plaintext_len)
{
    std::vector<u8> p(std::max<usize>(plaintext_len, 20), 0);
    p[0] = 0x45;
    p[2] = static_cast<u8>(total_length >> 8U);
    p[3] = static_cast<u8>(total_length);
    p.resize(plaintext_len);
    return p;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): as for ipv4
std::vector<u8> ipv6(usize payload_length, usize plaintext_len)
{
    std::vector<u8> p(std::max<usize>(plaintext_len, 40), 0);
    p[0] = 0x60;
    p[4] = static_cast<u8>(payload_length >> 8U);
    p[5] = static_cast<u8>(payload_length);
    p.resize(plaintext_len);
    return p;
}

// §1.5: an IP length inconsistent with the decrypted length is dropped.
TEST(InnerPacketTest, IpLengthMustFitThePlaintext)
{
    for (usize total = 0; total <= 100; ++total) {
        bool const ok = total >= 20 && total <= 80;
        EXPECT_EQ(InnerPacketView::parse(ipv4(total, 80)).has_value(), ok) << "v4 total " << total;
    }
    for (usize payload = 0; payload <= 60; ++payload) {
        bool const ok = payload <= 40;
        EXPECT_EQ(InnerPacketView::parse(ipv6(payload, 80)).has_value(), ok)
            << "v6 payload " << payload;
    }
}

TEST(InnerPacketTest, TooShortOrWrongVersionIsRejected)
{
    EXPECT_FALSE(InnerPacketView::parse({}).has_value());
    for (usize len = 1; len < 20; ++len) {
        EXPECT_FALSE(InnerPacketView::parse(ipv4(len, len)).has_value()) << len;
    }
    for (usize len = 20; len < 40; ++len) {
        EXPECT_FALSE(InnerPacketView::parse(ipv6(0, len)).has_value()) << len;
    }
    for (unsigned version = 0; version < 16; ++version) {
        auto p = ipv4(40, 40); // also a valid IPv6 shape with payload 0 at version 6
        p[4] = p[5] = 0;
        p[0] = static_cast<u8>((version << 4U) | 5U);
        bool const ok = version == 4 || version == 6;
        EXPECT_EQ(InnerPacketView::parse(p).has_value(), ok) << "version " << version;
    }
}

// 0042: an IPv4 header length below 5 words is not a valid header.
TEST(InnerPacketTest, Ipv4HeaderLengthBelowFiveIsRejected)
{
    for (unsigned ihl = 0; ihl < 16; ++ihl) {
        auto p = ipv4(60, 60);
        p[0] = static_cast<u8>(0x40U | ihl);
        EXPECT_EQ(InnerPacketView::parse(p).has_value(), ihl >= 5) << "ihl " << ihl;
    }
}

} // namespace
} // namespace styx::proto
