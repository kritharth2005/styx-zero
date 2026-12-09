// Feature 4 §5 and §11.1: the checksum kernels against a byte-at-a-time
// RFC 1071 reference, for every length up to 300 at every alignment, random
// lengths up to 65,535, chaining, and RFC 1071's worked example.

#include "styx/io/csum.hpp"
#include "styx/io/short_copy.hpp"

#include "styx/core/types.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <random>
#include <span>
#include <string>
#include <vector>

namespace styx::io {
namespace {

// RFC 1071 one word at a time, in network order: the checksum's two bytes
// as a big-endian number.
u16 reference(std::span<u8 const> data, u32 seed_net = 0)
{
    u64 sum = seed_net;
    for (usize i = 0; i + 1 < data.size(); i += 2) {
        sum += (u32{data[i]} << 8U) | data[i + 1];
    }
    if (data.size() % 2 != 0) {
        sum += u32{data.back()} << 8U;
    }
    while ((sum >> 16U) != 0) {
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }
    return static_cast<u16>(~sum & 0xFFFFU);
}

// A folded kernel result as the two bytes it stores, read big-endian.
u16 as_network(u16 folded)
{
    std::array<u8, 2> b{};
    std::memcpy(b.data(), &folded, b.size());
    return static_cast<u16>((u32{b[0]} << 8U) | b[1]);
}

std::vector<CsumKernels> kernels()
{
    std::vector<CsumKernels> k{csum_scalar()};
    if (csum_avx2().partial != nullptr) {
        k.push_back(csum_avx2());
    }
    return k;
}

std::vector<u8> random_bytes(std::mt19937& rng, usize n)
{
    std::uniform_int_distribution<unsigned> byte(0, 255);
    std::vector<u8> v(n);
    std::ranges::generate(v, [&] { return static_cast<u8>(byte(rng)); });
    return v;
}

// Checks partial and copy for `len` bytes at source offset `so` and
// destination offset `dof` inside larger buffers.
void check(CsumKernels const& k, std::mt19937& rng, usize len, usize so, usize dof)
{
    std::vector<u8> const src = random_bytes(rng, len + so + 1);
    std::vector<u8> dst(len + dof + 1, 0xA5);
    auto const in = std::span<u8 const>(src).subspan(so, len);
    u16 const want = reference(in);

    EXPECT_EQ(as_network(csum_fold(k.partial(in, 0))), want)
        << k.name << " partial, len " << len << " at " << so;

    CsumPartial const copied = k.copy(std::span<u8>(dst).subspan(dof, len), in, 0);
    EXPECT_EQ(as_network(csum_fold(copied)), want)
        << k.name << " copy, len " << len << " from " << so << " to " << dof;
    EXPECT_TRUE(std::ranges::equal(std::span<u8 const>(dst).subspan(dof, len), in))
        << k.name << " copy changed the bytes, len " << len;
    // Nothing written outside the destination.
    EXPECT_TRUE(
        std::ranges::all_of(std::span<u8 const>(dst).first(dof), [](u8 b) { return b == 0xA5; }));
    EXPECT_EQ(dst[dof + len], 0xA5);
}

TEST(Csum, Rfc1071WorkedExample)
{
    // RFC 1071 §3: these eight bytes sum to 0xddf2, so the checksum is
    // its complement.
    std::array<u8, 8> const bytes{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
    EXPECT_EQ(reference(bytes), static_cast<u16>(~0xddf2U & 0xFFFFU));
    for (auto const& k : kernels()) {
        EXPECT_EQ(as_network(csum_fold(k.partial(bytes, 0))), 0x220d) << k.name;
    }
}

TEST(Csum, EveryLengthUpTo300AtEveryAlignment)
{
    std::mt19937 rng(1071); // NOLINT(cert-msc32-c,cert-msc51-cpp): reproducible
    for (auto const& k : kernels()) {
        for (usize len = 0; len <= 300; ++len) {
            for (usize so = 0; so < 32; ++so) {
                check(k, rng, len, so, (so * 7) % 32);
            }
        }
    }
}

TEST(Csum, RandomLengthsUpTo65535)
{
    std::mt19937 rng(65535); // NOLINT(cert-msc32-c,cert-msc51-cpp): reproducible
    std::uniform_int_distribution<usize> length(0, 65535);
    std::uniform_int_distribution<usize> offset(0, 63);
    for (auto const& k : kernels()) {
        for (int i = 0; i < 400; ++i) {
            check(k, rng, length(rng), offset(rng), offset(rng));
        }
        check(k, rng, 65535, 1, 3);
        check(k, rng, 65534, 0, 0);
    }
}

// All-zero data checksums to 0xFFFF, all-0xFF data to 0, and a sum that
// is exactly 0xFFFF before complementing folds the same way in every
// kernel.
TEST(Csum, FoldEdges)
{
    for (auto const& k : kernels()) {
        for (usize const len : {0U, 1U, 2U, 31U, 64U, 1400U, 65534U}) {
            std::vector<u8> const zeros(len, 0);
            std::vector<u8> const ones(len, 0xFF);
            EXPECT_EQ(as_network(csum_fold(k.partial(zeros, 0))), reference(zeros)) << k.name;
            EXPECT_EQ(as_network(csum_fold(k.partial(ones, 0))), reference(ones)) << k.name;
        }
        std::array<u8, 2> const ffff{0xFF, 0xFF};
        EXPECT_EQ(as_network(csum_fold(k.partial(ffff, 0))), 0x0000) << k.name;
    }
}

// Even-length pieces chain through the seed, in any kernel mix, and
// csum_add combines sums taken separately.
TEST(Csum, ChainsThroughTheSeed)
{
    std::mt19937 rng(42); // NOLINT(cert-msc32-c,cert-msc51-cpp): reproducible
    std::uniform_int_distribution<usize> half(0, 900);
    auto const all = kernels();
    for (int i = 0; i < 300; ++i) {
        usize const a = 2 * half(rng);
        std::vector<u8> const data = random_bytes(rng, a + half(rng) + 1);
        auto const first = std::span<u8 const>(data).first(a);
        auto const rest = std::span<u8 const>(data).subspan(a);
        u16 const want = reference(data);
        for (auto const& k1 : all) {
            for (auto const& k2 : all) {
                CsumPartial const chained = k2.partial(rest, k1.partial(first, 0));
                EXPECT_EQ(as_network(csum_fold(chained)), want) << k1.name << "+" << k2.name;
                CsumPartial const added = csum_add(k1.partial(first, 0), k2.partial(rest, 0));
                EXPECT_EQ(as_network(csum_fold(added)), want) << k1.name << "+" << k2.name;
            }
        }
    }
}

TEST(Csum, CsumAddCarriesAround)
{
    EXPECT_EQ(csum_add(0xFFFF'FFFFU, 1), 1U);
    EXPECT_EQ(csum_add(0x8000'0000U, 0x8000'0000U), 1U);
    EXPECT_EQ(csum_add(0, 0), 0U);
}

TEST(Csum, SelectPrefersAvx2WhenTheCpuHasIt)
{
    std::string const chosen = select_csum().name;
    if (csum_avx2().partial != nullptr) {
        EXPECT_EQ(chosen, "avx2");
    } else {
        EXPECT_EQ(chosen, "scalar");
    }
}

// short_copy (decision 0037) copies exactly n bytes for every n it takes,
// at every source and destination alignment, and writes nothing past n.
TEST(ShortCopy, EveryLengthAndAlignment)
{
    std::array<u8, 512> src{};
    for (usize i = 0; i < src.size(); ++i) {
        src.at(i) = static_cast<u8>((i * 131U) + 7U);
    }
    for (usize n = 0; n <= detail::short_copy_max; ++n) {
        for (usize sa = 0; sa < 16; ++sa) {
            for (usize da = 0; da < 16; ++da) {
                std::array<u8, 512> dst{};
                dst.fill(0xEE);
                detail::short_copy(std::span(dst).subspan(da, n),
                                   std::span<u8 const>(src).subspan(sa, n));
                for (usize i = 0; i < dst.size(); ++i) {
                    u8 const want = i >= da && i < da + n ? src.at(sa + i - da) : u8{0xEE};
                    ASSERT_EQ(dst.at(i), want) << "n=" << n << " sa=" << sa << " da=" << da;
                }
            }
        }
    }
}

} // namespace
} // namespace styx::io
