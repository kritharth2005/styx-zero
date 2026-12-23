#ifndef STYX_CRYPTO_DETAIL_AEAD_AVX2_H
#define STYX_CRYPTO_DETAIL_AEAD_AVX2_H

/* One-pass ChaCha20-Poly1305 on HACL*'s verified AVX2 parts (decision 0047).
   AVX2 builds only; call only when EverCrypt reports vec256. In place. */

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void styx_aead_avx2_encrypt(uint8_t* key, uint8_t* nonce, uint32_t adlen, uint8_t* ad, uint32_t len,
                            uint8_t* data, uint8_t* tag);

/* 0 on success; on failure `data` is unchanged. */
uint32_t styx_aead_avx2_decrypt(uint8_t* key, uint8_t* nonce, uint32_t adlen, uint8_t* ad,
                                uint32_t len, uint8_t* data, uint8_t* tag);

#ifdef __cplusplus
}
#endif

#endif
