#include "styx/session/cookie.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/aead.hpp"
#include "styx/crypto/blake2s.hpp"
#include "styx/crypto/ct.hpp"
#include "styx/crypto/secret.hpp"
#include "styx/crypto/x25519.hpp"
#include "styx/crypto/xaead.hpp"
#include "styx/proto/constants.hpp"
#include "styx/proto/messages.hpp"
#include "styx/session/random.hpp"

#include <algorithm>
#include <array>
#include <span>
#include <string_view>

namespace styx::session {
namespace {

// HASH(label ‖ public key), the mac1 key and the cookie-reply key (§1.2, §1.4).
void labelled_hash(std::span<u8, 32> out, std::string_view label,
                   crypto::X25519PublicKey const& key) noexcept
{
    std::array<u8, 8 + 32> buf{};
    STYX_ASSERT(label.size() == 8);
    std::ranges::copy(label, buf.begin());
    std::ranges::copy(key, buf.begin() + 8);
    crypto::hash(out, buf);
}

// The bytes a MAC covers: everything before mac1 (mac1) or before mac2 (mac2).
std::span<u8 const> before_mac1(std::span<u8 const> msg) noexcept
{
    return msg.first(msg.size() - macs_size);
}

std::span<u8 const> before_mac2(std::span<u8 const> msg) noexcept
{
    return msg.first(msg.size() - mac_size);
}

constexpr i64 cookie_secret_lifetime_ns = proto::cookie_secret_rotation_s * ns_per_s;
constexpr i64 cookie_use_lifetime_ns = proto::cookie_lifetime_at_initiator_s * ns_per_s;

} // namespace

SourceAddress SourceAddress::v4(std::array<u8, 4> const& a, u16 port) noexcept
{
    SourceAddress s;
    std::ranges::copy(a, s.ip.begin());
    s.ip_len = 4;
    s.port = port;
    return s;
}

SourceAddress SourceAddress::v6(std::array<u8, 16> const& a, u16 port) noexcept
{
    SourceAddress s;
    s.ip = a;
    s.ip_len = 16;
    s.port = port;
    return s;
}

CookieChecker::CookieChecker(crypto::X25519PublicKey const& own_static_public) noexcept
{
    labelled_hash(mac1_key_, proto::v1::label_mac1, own_static_public);
    labelled_hash(reply_key_.mutable_bytes(), proto::v1::label_cookie, own_static_public);
}

bool CookieChecker::check_mac1(std::span<u8 const> msg) const noexcept
{
    STYX_ASSERT(msg.size() > macs_size);
    std::array<u8, mac_size> expected{};
    crypto::mac(expected, mac1_key_, before_mac1(msg));
    return crypto::ct_equal(expected, msg.subspan(msg.size() - macs_size, mac_size));
}

void CookieChecker::make_cookie(Cookie& out, SourceAddress const& src, MonoTime now,
                                RandomSource& rng) noexcept
{
    if (!has_secret_ || now - secret_born_ >= cookie_secret_lifetime_ns) {
        rng.fill(secret_.mutable_bytes());
        secret_born_ = now;
        has_secret_ = true;
    }
    // MAC(R, IP ‖ port as u16 big-endian) (§2.4).
    std::array<u8, 16 + 2> input{};
    auto const ip = src.ip_bytes();
    std::ranges::copy(ip, input.begin());
    input.at(ip.size()) = static_cast<u8>(src.port >> 8U);
    input.at(ip.size() + 1) = static_cast<u8>(src.port);
    crypto::mac(out.mutable_bytes(), secret_.bytes(), std::span{input}.first(ip.size() + 2));
}

bool CookieChecker::check_mac2(std::span<u8 const> msg, SourceAddress const& src, MonoTime now,
                               RandomSource& rng) noexcept
{
    STYX_ASSERT(msg.size() > macs_size);
    Cookie cookie;
    make_cookie(cookie, src, now, rng);
    std::array<u8, mac_size> expected{};
    crypto::mac(expected, cookie.bytes(), before_mac2(msg));
    return crypto::ct_equal(expected, msg.last(mac_size));
}

void CookieChecker::create_reply(std::span<u8, proto::cookie_reply_size> out,
                                 std::span<u8 const> msg, SourceAddress const& src, MonoTime now,
                                 RandomSource& rng) noexcept
{
    namespace L = proto::layout;
    STYX_ASSERT(msg.size() > macs_size);
    Cookie cookie;
    make_cookie(cookie, src, now, rng);

    std::ranges::fill(out, u8{0});
    out[0] = static_cast<u8>(proto::MessageType::cookie_reply);
    // receiver_index: the sender_index of the message answered (offset 4 in
    // both an initiation and a response).
    std::copy_n(msg.begin() + 4, 4, out.begin() + L::cookie_receiver_index);
    auto nonce = out.subspan<L::cookie_nonce, L::cookie_nonce_size>();
    rng.fill(nonce);
    auto enc = out.subspan<L::cookie_encrypted_cookie, L::encrypted_cookie_size>();
    std::ranges::copy(cookie.bytes(), enc.begin());
    // XAEAD(HASH("cookie--" ‖ own static), nonce, cookie, AD = mac1 of the answered message).
    crypto::xaead_encrypt(reply_key_, nonce, msg.subspan(msg.size() - macs_size, mac_size),
                          enc.first<mac_size>(), enc.subspan<mac_size, crypto::aead_tag_size>());
}

CookieGenerator::CookieGenerator(crypto::X25519PublicKey const& peer_static_public) noexcept
{
    labelled_hash(mac1_key_, proto::v1::label_mac1, peer_static_public);
    labelled_hash(reply_key_.mutable_bytes(), proto::v1::label_cookie, peer_static_public);
}

void CookieGenerator::add_macs(std::span<u8> msg, MonoTime now) noexcept
{
    STYX_ASSERT(msg.size() > macs_size);
    auto mac1 = msg.subspan(msg.size() - macs_size, mac_size);
    auto mac2 = msg.last(mac_size);
    crypto::mac(mac1.first<mac_size>(), mac1_key_, before_mac1(msg));
    std::ranges::copy(mac1, last_mac1_.begin());
    has_last_mac1_ = true;
    if (has_cookie_ && now - cookie_time_ < cookie_use_lifetime_ns) {
        crypto::mac(mac2.first<mac_size>(), cookie_.bytes(), before_mac2(msg));
    } else {
        std::ranges::fill(mac2, u8{0});
    }
}

bool CookieGenerator::consume_reply(proto::CookieReplyView const& reply, MonoTime now) noexcept
{
    if (!has_last_mac1_) {
        return false;
    }
    std::array<u8, proto::layout::encrypted_cookie_size> buf{};
    std::ranges::copy(reply.encrypted_cookie(), buf.begin());
    auto const ok = crypto::xaead_decrypt(
        reply_key_, reply.nonce(), last_mac1_, std::span{buf}.first<mac_size>(),
        std::span{buf}.subspan<mac_size, crypto::aead_tag_size>());
    if (ok) {
        std::copy_n(buf.begin(), mac_size, cookie_.mutable_bytes().begin());
        cookie_time_ = now;
        has_cookie_ = true;
    }
    crypto::zeroize(buf);
    return ok.has_value();
}

} // namespace styx::session
