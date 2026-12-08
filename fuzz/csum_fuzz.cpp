// Feature 4 §11.3: the checksum kernels against each other and against a
// byte-at-a-time RFC 1071 reference. The first input byte picks the source
// offset, destination offset and split point; the rest is the data. Any
// disagreement traps.

#include "styx/io/csum.hpp"

#include "styx/core/types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

namespace {

using namespace styx;
using namespace styx::io;

void check(bool ok)
{
    if (!ok) {
        __builtin_trap();
    }
}

u16 reference(std::span<u8 const> data)
{
    u64 sum = 0;
    for (usize i = 0; i + 1 < data.size(); i += 2) {
        sum += (u32{data[i]} << 8U) | data[i + 1];
    }
    if (data.size() % 2 != 0) {
        sum += u32{data.back()} << 8U;
    }
    constexpr u64 low16 = 0xFFFFU;
    while ((sum >> 16U) != 0) {
        sum = (sum & low16) + (sum >> 16U);
    }
    return static_cast<u16>(~sum & low16);
}

u16 as_network(u16 folded)
{
    std::array<u8, 2> b{};
    std::memcpy(b.data(), &folded, b.size());
    return static_cast<u16>((u32{b[0]} << 8U) | b[1]);
}

constexpr usize max_len = 65536;
constexpr usize slack = 32;
// Scratch buffers, static so an input costs no allocation.
std::array<u8, max_len + slack>
    g_src{}; // NOLINT(cppcoreguidelines-avoid-non-const-global-variables)
std::array<u8, max_len + slack>
    g_dst{}; // NOLINT(cppcoreguidelines-avoid-non-const-global-variables)

} // namespace

extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size)
{
    if (size == 0) {
        return 0;
    }
    std::span<u8 const> const in(data, size);
    u8 const knobs = in[0];
    auto const payload = in.subspan(1).first(std::min(in.size() - 1, max_len));
    usize const so = knobs % slack;
    usize const dof = (knobs / 2U) % slack;
    std::ranges::copy(payload, std::span(g_src).subspan(so).begin());
    auto const src = std::span<u8 const>(g_src).subspan(so, payload.size());
    auto const dst = std::span(g_dst).subspan(dof, payload.size());

    u16 const want = reference(payload);
    for (CsumKernels const& k : {csum_scalar(), csum_avx2()}) {
        if (k.partial == nullptr) {
            continue;
        }
        check(as_network(csum_fold(k.partial(src, 0))) == want);
        check(as_network(csum_fold(k.copy(dst, src, 0))) == want);
        check(std::ranges::equal(dst, payload));
        // Chained at an even split point.
        usize const split = std::min<usize>((usize{knobs} * 2U), payload.size()) & ~usize{1};
        CsumPartial const chained = k.partial(src.subspan(split), k.partial(src.first(split), 0));
        check(as_network(csum_fold(chained)) == want);
    }
    return 0;
}
