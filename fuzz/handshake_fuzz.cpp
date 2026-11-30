// libFuzzer targets for the handshake (feature 1 §10.5): the responder
// pipeline from raw bytes, message 2 at the initiator, and cookie replies.
// One binary per variant, chosen by STYX_FUZZ_HS at compile time.
//
// The engines use the golden vectors' identities, so the golden messages in
// tests/vectors/generated/fuzz_seeds/ are valid seeds and the fuzzer starts
// inside the cryptography. Every input gets fresh engines (deterministic
// runs). Each target checks properties and traps on a violation:
// - the engine's scratch is all zero after every call (owner requirement);
// - outcomes are consistent with the input;
// - (message 2) a datagram that does not complete the handshake leaves it
//   pending: the genuine response still completes it afterwards.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/blake2s.hpp"
#include "styx/crypto/x25519.hpp"
#include "styx/proto/messages.hpp"
#include "styx/session/cookie.hpp"
#include "styx/session/handshake.hpp"
#include "styx/session/index_table.hpp"
#include "styx/session/noise.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/random.hpp"
#include "styx/session/rcu.hpp"
#include "styx/session/sessions.hpp"

#include "handshake_cookie.hpp" // IWYU pragma: keep (used by the cookie-reply variant)
#include "handshake_psk_zero.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <span>
#include <string_view>
#include <utility>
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

std::vector<u8> hex(std::string_view s)
{
    constexpr int hex_letter_base = 10; // 'a' is 10
    auto nib = [](char c) {
        return static_cast<u8>(c <= '9' ? c - '0' : c - 'a' + hex_letter_base);
    };
    std::vector<u8> out(s.size() / 2);
    for (usize i = 0; i < out.size(); ++i) {
        out[i] = static_cast<u8>((nib(s[2 * i]) << 4U) | nib(s[(2 * i) + 1]));
    }
    return out;
}

template <usize N>
std::array<u8, N> hex_array(std::string_view s)
{
    std::array<u8, N> a{};
    auto const v = hex(s);
    std::copy_n(v.begin(), N, a.begin());
    return a;
}

// Queued values first, then a deterministic BLAKE2s counter stream.
class FuzzRandom final : public RandomSource {
public:
    void push(std::vector<u8> v) { queue_.push_back(std::move(v)); }
    void fill(std::span<u8> out) noexcept override
    {
        if (!queue_.empty() && queue_.front().size() == out.size()) {
            std::ranges::copy(queue_.front(), out.begin());
            queue_.pop_front();
            return;
        }
        for (usize done = 0; done < out.size(); ++counter_) {
            std::array<u8, 8> c{};
            for (usize i = 0; i < 8; ++i) {
                c.at(i) = static_cast<u8>(counter_ >> (8U * i));
            }
            std::array<u8, crypto::hash_size> block{};
            crypto::hash(block, c);
            usize const n = std::min(block.size(), out.size() - done);
            std::copy_n(block.begin(), n, out.begin() + static_cast<std::ptrdiff_t>(done));
            done += n;
        }
    }

private:
    std::deque<std::vector<u8>> queue_;
    u64 counter_ = 0;
};

// A real IndexTable whose draws are queued indices, then FuzzRandom's
// deterministic bytes.
struct FuzzIndices {
    void push(u32 i)
    {
        std::vector<u8> le(4);
        for (usize b = 0; b < le.size(); ++b) {
            le[b] = static_cast<u8>(i >> (8U * b));
        }
        rng.push(std::move(le));
    }

    FuzzRandom rng;
    IndexTable table{64, rng};
    std::unique_ptr<SessionTable> sessions =
        SessionTable::create({.max_peers = 1, .keypair_slots = 8}, table).value();
};

namespace z = styx::vectors::handshake_psk_zero;

SourceAddress const src = SourceAddress::v4({192, 0, 2, 1}, 51820);
MonoTime const t0{1000 * ns_per_s};
[[maybe_unused]] WallTime const wall{.unix_seconds = static_cast<i64>(z::wall_clock__unix_seconds),
                                     .nanoseconds = static_cast<u32>(z::wall_clock__nanoseconds)};
std::array<u8, 32> const no_psk{};

struct Side {
    FuzzRandom rng;
    FuzzIndices idx;
    HandshakeEngine engine;
    PeerId peer{};

    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters): named at every call site below
    Side(std::string_view own_private, std::string_view peer_public)
        : engine(HandshakeEngine::create(StaticIdentity::from_private(hex_array<32>(own_private)),
                                         HandshakeConfig{}, rng, idx.table, *idx.sessions)
                     .value())
        , peer(engine.add_peer(hex_array<32>(peer_public), no_psk).value())
    {
    }
};

// mac1 covers every byte before it, so almost any mutation of a handshake
// message is dropped at mac1 and never reaches the DHs and AEADs. Each target
// therefore also feeds a copy with mac1 (and mac2) recomputed for the
// receiver, which lets mutated bodies through to the cryptography.
[[maybe_unused]] std::vector<u8> with_valid_macs(std::span<u8 const> in,
                                                 crypto::X25519PublicKey const& receiver)
{
    std::vector<u8> m(in.begin(), in.end());
    if (m.size() > macs_size) {
        CookieGenerator(receiver).add_macs(m, t0);
    }
    return m;
}

[[maybe_unused]] void check_outcome(Outcome const& o, std::span<u8 const> in)
{
    if (o.kind == Outcome::Kind::send_response) {
        check(proto::InitiationView::parse(in).has_value());
        auto const r = proto::ResponseView::parse(o.response);
        check(r.has_value());
        check(r->receiver_index() == proto::InitiationView::parse(in)->sender_index());
        check(o.keypair != nullptr);
        check(!std::ranges::all_of(o.keypair->send_key.bytes(), [](u8 b) { return b == 0; }));
    }
    if (o.kind == Outcome::Kind::send_cookie_reply) {
        check(proto::CookieReplyView::parse(o.cookie_reply).has_value());
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size)
{
    std::span<u8 const> const in{data, size};
    static RcuThread const rcu; // the fuzzing thread installs and retires keypairs

#if STYX_FUZZ_HS == 0 // responder pipeline (§3), not under load, then under load
    Side rsp(z::identities__responder_static_private, z::identities__initiator_static_public);
    auto const remaced = with_valid_macs(in, rsp.engine.public_key());
    // Past the 20 ms flood window, so each call can be accepted on its own.
    constexpr i64 gap_ns = 30 * ns_per_ms;
    MonoTime now = t0;
    for (std::span<u8 const> const msg : {in, std::span<u8 const>{remaced}}) {
        for (bool const under_load : {false, true}) {
            now = now + gap_ns;
            auto const o = rsp.engine.on_initiation(msg, src, under_load, now);
            check(rsp.engine.scratch_wiped());
            check_outcome(o, msg);
            if (!proto::InitiationView::parse(msg)) {
                check(o.kind == Outcome::Kind::drop && o.reason == DropReason::malformed);
            }
            if (o.kind == Outcome::Kind::send_cookie_reply) {
                check(under_load); // §3 step 3 only applies under load
            }
        }
    }
#elif STYX_FUZZ_HS == 1 // message 2 at the initiator
    Side ini(z::identities__initiator_static_private, z::identities__responder_static_public);
    ini.rng.push(hex(z::initiation__initiator_ephemeral_private));
    ini.idx.push(static_cast<u32>(z::initiation__sender_index));
    check(ini.engine.create_initiation(ini.peer, t0, wall).has_value());
    bool established = false;
    auto const remaced = with_valid_macs(in, ini.engine.public_key());
    for (std::span<u8 const> const msg : {in, std::span<u8 const>{remaced}}) {
        for (bool const under_load : {false, true}) {
            auto const o = ini.engine.on_response(msg, src, under_load, t0);
            check(ini.engine.scratch_wiped());
            established = established || o.kind == Outcome::Kind::session_established;
            if (o.kind == Outcome::Kind::session_established) {
                check(proto::ResponseView::parse(msg).has_value());
            }
        }
    }
    // Whatever the datagram did, the genuine response completes the
    // handshake unless the datagram already did.
    auto const genuine = hex(z::response__message);
    auto const done = ini.engine.on_response(genuine, src, false, t0);
    check(ini.engine.scratch_wiped());
    check((done.kind == Outcome::Kind::session_established) != established);
#elif STYX_FUZZ_HS == 2 // cookie replies
    namespace k = styx::vectors::handshake_cookie;
    Side ini(k::identities__initiator_static_private, k::identities__responder_static_public);
    ini.rng.push(hex(k::initiation_without_cookie__initiator_ephemeral_private));
    ini.idx.push(static_cast<u32>(k::initiation_without_cookie__sender_index));
    check(ini.engine.create_initiation(ini.peer, t0, wall).has_value());
    auto const o = ini.engine.on_cookie_reply(in, t0);
    bool const stored = o.kind == Outcome::Kind::cookie_stored;
    if (stored) {
        check(proto::CookieReplyView::parse(in).has_value());
    }
    // The next initiation carries mac2 exactly when a cookie was stored.
    auto const next = ini.engine.create_initiation(ini.peer, t0, wall).value();
    bool const has_mac2 =
        !std::ranges::all_of(std::span{next}.last(mac_size), [](u8 b) { return b == 0; });
    check(has_mac2 == stored);
#else
#error "STYX_FUZZ_HS must select a target"
#endif
    return 0;
}
