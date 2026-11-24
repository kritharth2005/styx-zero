// Constant-time equality used for mac1 and mac2 (feature 1 §3).
#include "styx/crypto/ct.hpp"

#include "styx/core/types.hpp"

#include <gtest/gtest.h>

#include <array>
#include <span>

namespace styx::crypto {
namespace {

TEST(CtEqualTest, EqualAndEveryOneBitDifference)
{
    std::array<u8, 16> a{};
    for (usize i = 0; i < a.size(); ++i) {
        a.at(i) = static_cast<u8>(i * 17);
    }
    EXPECT_TRUE(ct_equal(a, a));
    for (usize i = 0; i < a.size(); ++i) {
        for (unsigned bit = 0; bit < 8; ++bit) {
            auto b = a;
            b.at(i) ^= static_cast<u8>(1U << bit);
            EXPECT_FALSE(ct_equal(a, b)) << i << ":" << bit;
        }
    }
    EXPECT_TRUE(ct_equal(std::span<u8 const>{}, std::span<u8 const>{}));
}

} // namespace
} // namespace styx::crypto
