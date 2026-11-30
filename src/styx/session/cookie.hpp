#pragma once

// Cookies (feature 1 §1.4, §2.4) and the two MACs on handshake messages
// (§1.2, §1.3). Both message types end with mac1 then mac2, 16 bytes each.
//
// CookieChecker is the receiving side's: it checks mac1 and mac2 and makes
// cookie replies. CookieGenerator is per peer on the sending side: it adds
// mac1 and mac2 and stores the cookie from a reply. Both are owned by the
// handshake thread.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/secret.hpp"
#include "styx/crypto/x25519.hpp"
#include "styx/proto/constants.hpp"
#include "styx/proto/messages.hpp"
#include "styx/session/random.hpp"

#include <array>
#include <span>

namespace styx::session {

inline constexpr usize mac_size = 16;
inline constexpr usize macs_size = 2 * mac_size; // mac1 ‖ mac2 at the end of a message

// A datagram's source: IPv4 or IPv6 address and UDP port. The cookie is
// bound to both (§2.4).
struct SourceAddress {
    std::array<u8, 16> ip{};
    u8 ip_len = 0; // 4 or 16
    u16 port = 0;

    [[nodiscard]] static SourceAddress v4(std::array<u8, 4> const& a, u16 port) noexcept;
    [[nodiscard]] static SourceAddress v6(std::array<u8, 16> const& a, u16 port) noexcept;
    [[nodiscard]] std::span<u8 const> ip_bytes() const noexcept
    {
        return std::span{ip}.first(ip_len);
    }

    friend bool operator==(SourceAddress const&, SourceAddress const&) = default;
};

using Cookie = crypto::Secret<mac_size>;

class CookieChecker {
public:
    explicit CookieChecker(crypto::X25519PublicKey const& own_static_public) noexcept;

    // §3 step 2 / §1.2: mac1 = MAC(HASH("mac1----" ‖ own static), msg up
    // to mac1). Constant-time.
    [[nodiscard]] bool check_mac1(std::span<u8 const> msg) const noexcept;

    // §3 step 3: mac2 = MAC(cookie for `src`, msg up to mac2). Constant-time.
    [[nodiscard]] bool check_mac2(std::span<u8 const> msg, SourceAddress const& src, MonoTime now,
                                  RandomSource& rng) noexcept;

    // §1.4: a cookie reply to `msg` (an initiation or response that passed
    // mac1), for `src`.
    void create_reply(std::span<u8, proto::cookie_reply_size> out, std::span<u8 const> msg,
                      SourceAddress const& src, MonoTime now, RandomSource& rng) noexcept;

    // Where R lives, for the test that checks it is in locked memory.
    [[nodiscard]] std::span<u8 const> secret_location() const noexcept { return secret_.bytes(); }

private:
    // §2.4: cookie = MAC(R, IP ‖ port as u16 big-endian), with R rotated
    // every 120 s (drawn when first needed after it expires).
    void make_cookie(Cookie& out, SourceAddress const& src, MonoTime now,
                     RandomSource& rng) noexcept;

    std::array<u8, 32> mac1_key_{};
    crypto::SecretKey32 reply_key_; // HASH("cookie--" ‖ own static)
    crypto::SecretKey32 secret_;    // R
    MonoTime secret_born_{};
    bool has_secret_ = false;
};

class CookieGenerator {
public:
    explicit CookieGenerator(crypto::X25519PublicKey const& peer_static_public) noexcept;

    // Fill the last 32 bytes of an outgoing handshake message: mac1 always,
    // mac2 from the stored cookie if it is younger than 115 s (§2.4), else
    // zeros.
    void add_macs(std::span<u8> msg, MonoTime now) noexcept;

    // §1.4: decrypt a cookie reply to the last message sent with add_macs
    // (its mac1 is the AD) and store the cookie. False if it does not
    // authenticate or no message was sent.
    [[nodiscard]] bool consume_reply(proto::CookieReplyView const& reply, MonoTime now) noexcept;

    // Where the stored cookie lives, for the test that checks it is in
    // locked memory.
    [[nodiscard]] std::span<u8 const> cookie_location() const noexcept { return cookie_.bytes(); }

private:
    std::array<u8, 32> mac1_key_{};
    crypto::SecretKey32 reply_key_; // HASH("cookie--" ‖ peer static)
    Cookie cookie_;
    MonoTime cookie_time_{};
    bool has_cookie_ = false;
    std::array<u8, mac_size> last_mac1_{};
    bool has_last_mac1_ = false;
};

} // namespace styx::session
