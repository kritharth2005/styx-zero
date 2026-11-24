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

} // namespace
} // namespace styx::proto
