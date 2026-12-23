/* One-pass ChaCha20-Poly1305: the Poly1305 key block shares the first
   Vec256 pass with the message (decision 0047). */

#include "aead_avx2.h"

/* For poly1305_do_256; the AEAD entry points are renamed (0047). */
#define Hacl_AEAD_Chacha20Poly1305_Simd256_encrypt styx_hacl_aead256_encrypt
#define Hacl_AEAD_Chacha20Poly1305_Simd256_decrypt styx_hacl_aead256_decrypt
#include "Hacl_AEAD_Chacha20Poly1305_Simd256.c" /* NOLINT(bugprone-suspicious-include) */
#undef Hacl_AEAD_Chacha20Poly1305_Simd256_encrypt
#undef Hacl_AEAD_Chacha20Poly1305_Simd256_decrypt

#include "Hacl_Chacha20_Vec256.h"
#include "lib_memzero0.h"

#include <stdint.h>
#include <string.h>

/* Annex K memcpy_s is not in glibc; every length here is bounded by `pass`. */
/* NOLINTBEGIN(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling) */

enum {
    key_block = 64U,             /* block 0: the Poly1305 key */
    pass = 512U,                 /* one Vec256 pass: 8 blocks */
    head_max = pass - key_block, /* message bytes in the first pass */
    rest_counter = pass / 64U    /* block counter after the first pass */
};

/* False when the last 512-byte chunk holds over 448 bytes (0047). */
static int saves_a_pass(uint32_t len)
{
    uint32_t const last = len % pass;
    return len == 0U || (last != 0U && last <= head_max);
}

/* Key block, then data[0, head) XORed with keystream, into `first`. */
static uint32_t first_pass(uint8_t* first, uint8_t* key, uint8_t* nonce, uint32_t len,
                           uint8_t const* data)
{
    uint32_t const head = len < head_max ? len : head_max;
    memset(first, 0, key_block);
    if (head != 0U) {
        memcpy(first + key_block, data, head);
    }
    Hacl_Chacha20_Vec256_chacha20_encrypt_256(key_block + head, first, first, key, nonce, 0U);
    return head;
}

static void rest_pass(uint8_t* key, uint8_t* nonce, uint32_t len, uint32_t head, uint8_t* data)
{
    if (len > head) {
        Hacl_Chacha20_Vec256_chacha20_encrypt_256(len - head, data + head, data + head, key, nonce,
                                                  rest_counter);
    }
}

void styx_aead_avx2_encrypt(uint8_t* key, uint8_t* nonce, uint32_t adlen, uint8_t* ad, uint32_t len,
                            uint8_t* data, uint8_t* tag)
{
    if (!saves_a_pass(len)) {
        styx_hacl_aead256_encrypt(data, tag, data, len, ad, adlen, key, nonce);
        return;
    }
    uint8_t first[pass];
    uint32_t const head = first_pass(first, key, nonce, len, data);
    if (head != 0U) {
        memcpy(data, first + key_block, head);
    }
    rest_pass(key, nonce, len, head, data);
    poly1305_do_256(first, adlen, ad, len, data, tag);
    Lib_Memzero0_memzero0(first, key_block + head);
}

uint32_t styx_aead_avx2_decrypt(uint8_t* key, uint8_t* nonce, uint32_t adlen, uint8_t* ad,
                                uint32_t len, uint8_t* data, uint8_t* tag)
{
    if (!saves_a_pass(len)) {
        return styx_hacl_aead256_decrypt(data, data, len, ad, adlen, key, nonce, tag);
    }
    uint8_t first[pass];
    uint8_t computed[16U] = {0U};
    /* The tag is checked over `data` before anything is written. */
    uint32_t const head = first_pass(first, key, nonce, len, data);
    poly1305_do_256(first, adlen, ad, len, data, computed);
    uint8_t diff = 0U; /* constant time: branch only on the whole result */
    for (uint32_t i = 0U; i < sizeof computed; i++) {
        diff = (uint8_t)(diff | (computed[i] ^ tag[i]));
    }
    uint32_t r = 1U;
    if (diff == 0U) {
        if (head != 0U) {
            memcpy(data, first + key_block, head);
        }
        rest_pass(key, nonce, len, head, data);
        r = 0U;
    }
    Lib_Memzero0_memzero0(first, key_block + head);
    return r;
}
/* NOLINTEND(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling) */
