// Feature 6 §9: the §5 message validator, the route reply parser and the
// PTB builder. Oracles: an accepted message writes back to the same bytes;
// a PTB stays within its limit and quotes the packet's first bytes.

#include "styx/core/types.hpp"
#include "styx/io/ptb.hpp"
#include "styx/proto/messages.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace {

using namespace styx;

void check(bool ok)
{
    if (!ok) {
        __builtin_trap();
    }
}

[[maybe_unused]] void ctl(std::span<u8 const> in)
{
    auto const m = proto::parse_ctl(in);
    if (!m) {
        return;
    }
    std::vector<u8> out(in.size() + 16);
    check(proto::write_ctl(out, *m) == in.size());
    check(std::ranges::equal(std::span(out).first(in.size()), in));
}

[[maybe_unused]] void ptb(std::span<u8 const> in)
{
    if (in.size() < 2) {
        return;
    }
    auto const e = static_cast<u16>(in[0] | (in[1] << 8U));
    std::span<u8 const> const pkt = in.subspan(2);
    std::array<u8, io::ptb_max_v6> out{};
    usize const n = io::build_ptb(pkt, e, out);
    if (n == 0) {
        return;
    }
    usize const head = (out[0] >> 4U) == 4 ? 28 : 48;
    check(n <= ((out[0] >> 4U) == 4 ? io::ptb_max_v4 : io::ptb_max_v6));
    check(n > head &&
          std::ranges::equal(std::span(out).subspan(head, n - head), pkt.first(n - head)));
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size)
{
    std::span<u8 const> const in(data, size);
#if STYX_FUZZ_PMTU == 0
    ctl(in);
#elif STYX_FUZZ_PMTU == 1
    (void)proto::parse_route_reply(in);
#else
    ptb(in);
#endif
    return 0;
}
