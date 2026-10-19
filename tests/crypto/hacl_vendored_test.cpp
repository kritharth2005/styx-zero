// M0 check that the vendored HACL* tree compiles, links and runs its CPU
// detection on this target. Not a correctness test: RFC vectors for each
// primitive arrive with the C++ wrappers in M2.
#include <EverCrypt_AutoConfig2.h>
#include <EverCrypt_Chacha20Poly1305.h>
#include <EverCrypt_Curve25519.h>
#include <Hacl_Hash_Blake2s.h>

// Upstream's lib_memzero0.h has no extern "C" guard (the other headers do).
extern "C" {
#include <lib_memzero0.h>
}

#include <gtest/gtest.h>

namespace {

// Taking a function's address forces the linker to resolve the symbol. The
// volatile copy stops the compiler from folding the comparison (and GCC's
// -Waddress from rejecting it as always true).
template <typename F>
bool linked(F* fn)
{
    F* volatile copy = fn;
    return copy != nullptr;
}

TEST(HaclVendoredTest, EntryPointsForFeature1PrimitivesLink)
{
    EXPECT_TRUE(linked(&EverCrypt_Chacha20Poly1305_aead_encrypt));
    EXPECT_TRUE(linked(&EverCrypt_Chacha20Poly1305_aead_decrypt));
    EXPECT_TRUE(linked(&EverCrypt_Curve25519_scalarmult));
    EXPECT_TRUE(linked(&EverCrypt_Curve25519_secret_to_public));
    EXPECT_TRUE(linked(&Hacl_Hash_Blake2s_hash_with_key));
    EXPECT_TRUE(linked(&Lib_Memzero0_memzero0));
}

TEST(HaclVendoredTest, CpuDetectionIsConsistent)
{
    EverCrypt_AutoConfig2_init();

#if defined(__x86_64__)
    // On x86-64 the 256-bit ChaCha20-Poly1305 path requires AVX2, and the
    // 64-bit X25519 path requires both BMI2 and ADX (decision 0001).
    EXPECT_EQ(EverCrypt_AutoConfig2_has_vec256(), EverCrypt_AutoConfig2_has_avx2());
    EXPECT_EQ(EverCrypt_AutoConfig2_has_vec128(), EverCrypt_AutoConfig2_has_avx());
#elif defined(__aarch64__)
    // NEON is architectural on AArch64; HACL* selects it at compile time.
    EXPECT_TRUE(EverCrypt_AutoConfig2_has_vec128());
    EXPECT_FALSE(EverCrypt_AutoConfig2_has_vec256());
#else
    // 32-bit build: portable code only.
    EXPECT_FALSE(EverCrypt_AutoConfig2_has_vec128());
    EXPECT_FALSE(EverCrypt_AutoConfig2_has_vec256());
#endif

    RecordProperty("vec128", EverCrypt_AutoConfig2_has_vec128() ? 1 : 0);
    RecordProperty("vec256", EverCrypt_AutoConfig2_has_vec256() ? 1 : 0);
    RecordProperty("bmi2_adx",
                   EverCrypt_AutoConfig2_has_bmi2() && EverCrypt_AutoConfig2_has_adx() ? 1 : 0);
}

} // namespace
