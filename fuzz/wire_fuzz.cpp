// libFuzzer targets for the generated message validators (feature 1 §10.5),
// one binary per validator, chosen by STYX_FUZZ_WIRE at compile time.
//
// Not only "does not crash": each target checks the view against an exact
// oracle written from §1 (and decision 0005). Handshake messages parse iff
// the length is exact and the header word is the type; data parses iff the
// length is at least 32 and the header word is 4; and the accessors return
// the bytes at the documented offsets. The inner-packet target checks the
// version and IP length rules of §1.5 the same way. Any disagreement traps.

#include "styx/proto/messages.hpp"

#include "styx/core/types.hpp"
#include "styx/proto/constants.hpp" // IWYU pragma: keep (sizes used by all variants but classify)

#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>

namespace {

using namespace styx;
using namespace styx::proto;

void check(bool ok)
{
    if (!ok) {
        __builtin_trap();
    }
}

// The 32-bit little-endian word at `off`, or a value no header can have
// when the input is too short.
u32 word_at(std::span<u8 const> b, usize off)
{
    return b.size() >= off + 4 ? detail::load_u32_le(b, off) : std::numeric_limits<u32>::max();
}

// The view's field must be the input bytes at `off`, not a copy.
[[maybe_unused]] bool at(std::span<u8 const> in, usize off, std::span<u8 const> field)
{
    return field.data() == in.subspan(off).data();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size)
{
    std::span<u8 const> const in{data, size};
    [[maybe_unused]] u32 const header = word_at(in, layout::header); // not used by `inner`

#if STYX_FUZZ_WIRE == 0 // classify
    auto const r = classify(in);
    check(r.has_value() == (size >= 4 && header >= 1 && header <= 4));
    if (r) {
        check(static_cast<u32>(*r) == header);
    }
#elif STYX_FUZZ_WIRE == 1 // initiation
    auto const v = InitiationView::parse(in);
    check(v.has_value() == (size == initiation_size && header == 1));
    if (v) {
        check(at(in, 0, v->bytes()));
        check(v->sender_index() == word_at(in, layout::init_sender_index));
        check(at(in, layout::init_ephemeral, v->unencrypted_ephemeral()));
        check(at(in, layout::init_mac2, v->mac2()));
    }
#elif STYX_FUZZ_WIRE == 2 // response
    auto const v = ResponseView::parse(in);
    check(v.has_value() == (size == response_size && header == 2));
    if (v) {
        check(v->sender_index() == word_at(in, layout::resp_sender_index));
        check(v->receiver_index() == word_at(in, layout::resp_receiver_index));
        check(at(in, layout::resp_mac2, v->mac2()));
    }
#elif STYX_FUZZ_WIRE == 3 // cookie reply
    auto const v = CookieReplyView::parse(in);
    check(v.has_value() == (size == cookie_reply_size && header == 3));
    if (v) {
        check(v->receiver_index() == word_at(in, layout::cookie_receiver_index));
        check(at(in, layout::cookie_encrypted_cookie, v->encrypted_cookie()));
    }
#elif STYX_FUZZ_WIRE == 4 // data
    auto const v = DataView::parse(in);
    check(v.has_value() == (size >= data_min_size && header == 4));
    if (v) {
        check(v->receiver_index() == word_at(in, layout::data_receiver_index));
        u64 const lo = word_at(in, layout::data_counter);
        u64 const hi = word_at(in, layout::data_counter + 4);
        check(v->counter() == (lo | (hi << 32U)));
        check(at(in, data_header_size, v->ciphertext()));
        check(v->ciphertext().size() == size - data_header_size);
    }
#elif STYX_FUZZ_WIRE == 5 // inner IP packet (§1.5, §6.1 step 12)
    auto const v = InnerPacketView::parse(in);
    auto be16 = [&](usize off) {
        return (usize{in[off]} << 8U) | in[off + 1];
    };
    constexpr usize v4_hdr = layout::ipv4_header_size;
    constexpr usize v6_hdr = layout::ipv6_header_size;
    unsigned const version = size > 0 ? (in[0] >> 4U) : 0;
    bool const v4 = version == 4 && size >= v4_hdr && (in[0] & 0x0FU) >= 5 && // IHL (0042)
                    be16(layout::ipv4_total_length) >= v4_hdr &&
                    be16(layout::ipv4_total_length) <= size;
    bool const v6 =
        version == 6 && size >= v6_hdr && v6_hdr + be16(layout::ipv6_payload_length) <= size;
    check(v.has_value() == (v4 || v6));
    if (v) {
        check(v->family() == (v4 ? IpFamily::v4 : IpFamily::v6));
        check(v->packet().data() == in.data());
        check(v->packet().size() ==
              (v4 ? be16(layout::ipv4_total_length) : v6_hdr + be16(layout::ipv6_payload_length)));
        check(at(in, v4 ? layout::ipv4_source : layout::ipv6_source, v->source()));
        check(v->source().size() == (v4 ? 4U : 16U));
    }
#else
#error "STYX_FUZZ_WIRE must select a validator"
#endif
    return 0;
}
