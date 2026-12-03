// The wrappers initialise EverCrypt's CPU dispatch before main (aead.cpp,
// x25519.cpp), so no caller has to. ctest runs each test in its own
// process, so nothing in this test has called EverCrypt_AutoConfig2_init().
#include "styx/crypto/aead.hpp"
#include "styx/crypto/cpu_dispatch.hpp"
#include "styx/crypto/x25519.hpp"

#include <EverCrypt_AutoConfig2.h>

#include <gtest/gtest.h>

#include <array>

namespace styx::crypto {
namespace {

TEST(DispatchTest, InitialisedBeforeMain)
{
#if defined(__x86_64__)
    EXPECT_EQ(EverCrypt_AutoConfig2_has_avx2(), __builtin_cpu_supports("avx2") != 0);
    EXPECT_EQ(EverCrypt_AutoConfig2_has_bmi2() && EverCrypt_AutoConfig2_has_adx(),
              __builtin_cpu_supports("bmi2") != 0 && __builtin_cpu_supports("adx") != 0);
#elif defined(__aarch64__)
    EXPECT_TRUE(EverCrypt_AutoConfig2_has_vec128());
#else
    // 32-bit build: portable code only (decision 0001).
    EXPECT_FALSE(EverCrypt_AutoConfig2_has_vec128());
    EXPECT_FALSE(EverCrypt_AutoConfig2_has_vec256());
#endif
    // Keep both translation units linked, as a real program would.
    EXPECT_NE(&aead_encrypt, nullptr);
    EXPECT_NE(&x25519_public_key, nullptr);
}

// Feature 2 K4 (decision 0018): styx-engine calls init_cpu_dispatch() in
// startup step 5, after the constructors have already run it. A second
// call must leave every flag as it was.
TEST(DispatchTest, ExplicitInitIsIdempotent)
{
    auto const flags = [] {
        return std::array{EverCrypt_AutoConfig2_has_avx(),    EverCrypt_AutoConfig2_has_avx2(),
                          EverCrypt_AutoConfig2_has_bmi2(),   EverCrypt_AutoConfig2_has_adx(),
                          EverCrypt_AutoConfig2_has_vec128(), EverCrypt_AutoConfig2_has_vec256()};
    };
    auto const before = flags();
    init_cpu_dispatch();
    init_cpu_dispatch();
    EXPECT_EQ(flags(), before);
}

} // namespace
} // namespace styx::crypto
