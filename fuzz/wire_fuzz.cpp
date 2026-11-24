// libFuzzer targets for the generated message validators (feature 1 §10.5),
// one binary per validator, chosen by STYX_FUZZ_WIRE at compile time.
//
// Not only "does not crash": each target checks the view against an exact
// oracle written from §1 (and decision 0005). Handshake messages parse iff
// the length is exact and the header word is the type; data parses iff the
// length is at least 32 and the header word is 4; and the accessors return
// the bytes at the documented offsets. Any disagreement traps.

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
    u32 const header = word_at(in, layout::header);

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
#else
#error "STYX_FUZZ_WIRE must select a validator"
#endif
    return 0;
}
