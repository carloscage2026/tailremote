#ifndef TAILWG_CRYPTO_H
#define TAILWG_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/* X25519 (RFC 7748) */
void tailwg_x25519_clamp(uint8_t k[32]);
int tailwg_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
void tailwg_x25519_base(uint8_t out[32], const uint8_t scalar[32]);
int tailwg_is_zero32(const uint8_t x[32]);

/* BLAKE2s (RFC 7693) */
typedef struct tailwg_blake2s_ctx_s {
    uint32_t h[8];
    uint32_t t[2];
    uint32_t f[2];
    uint8_t buf[64];
    size_t buflen;
    size_t outlen;
} tailwg_blake2s_ctx_t;

int tailwg_blake2s_init(tailwg_blake2s_ctx_t *ctx, size_t outlen, const uint8_t *key, size_t keylen);
void tailwg_blake2s_update(tailwg_blake2s_ctx_t *ctx, const uint8_t *in, size_t inlen);
void tailwg_blake2s_final(tailwg_blake2s_ctx_t *ctx, uint8_t *out);
int tailwg_blake2s(uint8_t *out, size_t outlen, const uint8_t *key, size_t keylen, const uint8_t *in, size_t inlen);

/* HMAC-BLAKE2s & WireGuard KDFs */
void tailwg_hmac_blake2s(uint8_t out[32], const uint8_t *key, size_t keylen, const uint8_t *in, size_t inlen);
void tailwg_kdf1(uint8_t out1[32], const uint8_t key[32], const uint8_t *input, size_t input_len);
void tailwg_kdf2(uint8_t out1[32], uint8_t out2[32], const uint8_t key[32], const uint8_t *input, size_t input_len);
void tailwg_kdf3(uint8_t out1[32], uint8_t out2[32], uint8_t out3[32], const uint8_t key[32], const uint8_t *input, size_t input_len);

/* ChaCha20 / HChaCha20 / Poly1305 / AEAD */
void tailwg_hchacha20(uint8_t out[32], const uint8_t key[32], const uint8_t nonce[16]);

/* AEAD_ChaCha20_Poly1305 (RFC 8439, 12-byte nonce) */
void tailwg_aead_encrypt(uint8_t *dst, /* len + 16 bytes */
                         const uint8_t key[32],
                         const uint8_t nonce[12],
                         const uint8_t *plain, size_t plain_len,
                         const uint8_t *ad, size_t ad_len);
int tailwg_aead_decrypt(uint8_t *dst, /* ct_len - 16 bytes (may be NULL if ct_len == 16) */
                        const uint8_t key[32],
                        const uint8_t nonce[12],
                        const uint8_t *ct, size_t ct_len,
                        const uint8_t *ad, size_t ad_len);

/* Convenience for WireGuard 64-bit LE counter nonce (4 zero bytes || LE64(counter)) */
void tailwg_wg_nonce(uint8_t nonce[12], uint64_t counter);

/* XChaCha20-Poly1305 (24-byte nonce, used by WireGuard Type 3 Cookie Reply) */
void tailwg_xaead_encrypt(uint8_t *dst, /* plain_len + 16 bytes */
                          const uint8_t key[32],
                          const uint8_t nonce[24],
                          const uint8_t *plain, size_t plain_len,
                          const uint8_t *ad, size_t ad_len);
int tailwg_xaead_decrypt(uint8_t *dst, /* ct_len - 16 bytes */
                         const uint8_t key[32],
                         const uint8_t nonce[24],
                         const uint8_t *ct, size_t ct_len,
                         const uint8_t *ad, size_t ad_len);

#endif /* TAILWG_CRYPTO_H */
