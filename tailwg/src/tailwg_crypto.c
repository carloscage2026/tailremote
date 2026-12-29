#include "tailwg.h"
#include "tailwg_platform.h"
#include "tailwg_crypto.h"

#include <string.h>

#if !defined(_WIN32)
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#endif

/* --- Random, Zeroize, Constant-time comparison, Time --- */

int tailwg_random_bytes(uint8_t *out, size_t len)
{
    if (len == 0) {
        return 0;
    }
    if (!out) {
        return -1;
    }
#if defined(_WIN32)
    return BCryptGenRandom(NULL, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? 0 : -1;
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, out + got, len - got);
        if (n > 0) {
            got += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            close(fd);
            return -1;
        }
    }
    close(fd);
    return 0;
#endif
}

void tailwg_zeroize(void *buf, size_t len)
{
    if (!buf || len == 0) {
        return;
    }
#if defined(_WIN32)
    SecureZeroMemory(buf, len);
#else
    volatile uint8_t *p = (volatile uint8_t *)buf;
    while (len--) {
        *p++ = 0;
    }
#endif
}

int tailwg_const_eq(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

int tailwg_is_zero32(const uint8_t x[32])
{
    uint8_t acc = 0;
    for (size_t i = 0; i < 32; i++) {
        acc |= x[i];
    }
    return acc == 0;
}

uint64_t tailwg_now_ms(void)
{
#if defined(_WIN32)
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
#endif
}

#if defined(_WIN32)
static BOOL CALLBACK tai64n_init_cs(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    (void)once;
    (void)ctx;
    InitializeCriticalSection((CRITICAL_SECTION *)param);
    return TRUE;
}
#endif

void tailwg_tai64n_now(uint8_t out[12])
{
    static uint64_t last_sec = 0;
    static uint32_t last_nsec = 0;
#if defined(_WIN32)
    static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    static CRITICAL_SECTION cs;
    InitOnceExecuteOnce(&once, tai64n_init_cs, &cs, NULL);
    EnterCriticalSection(&cs);
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    uint64_t ticks = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    /* FILETIME epoch 1601-01-01 -> Unix epoch 1970-01-01 is 11644473600 seconds */
    uint64_t unix_sec = (ticks / 10000000ULL) - 11644473600ULL;
    uint32_t nsec = (uint32_t)((ticks % 10000000ULL) * 100ULL);
#else
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&mu);
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t unix_sec = (uint64_t)ts.tv_sec;
    uint32_t nsec = (uint32_t)ts.tv_nsec;
#endif
    /* TAI64 offset: 2^62 + 10 (plus approx leap second offset; WireGuard only requires monotonic) */
    uint64_t sec = 0x400000000000000aULL + unix_sec;
    if (sec < last_sec || (sec == last_sec && nsec <= last_nsec)) {
        sec = last_sec;
        nsec = last_nsec + 1u;
        if (nsec >= 1000000000u) {
            nsec = 0;
            sec++;
        }
    }
    last_sec = sec;
    last_nsec = nsec;
#if defined(_WIN32)
    LeaveCriticalSection(&cs);
#else
    pthread_mutex_unlock(&mu);
#endif
    tailwg_store_be64(out, sec);
    tailwg_store_be32(out + 8, nsec);
}

/* --- X25519 (RFC 7748, TweetNaCl-style 16 x int64_t limbs) --- */

typedef int64_t wg_gf[16];

static const uint8_t kX25519BasePoint[32] = { 9 };

static void gf_set_zero(wg_gf o)
{
    for (int i = 0; i < 16; i++) o[i] = 0;
}

static void gf_car(wg_gf o)
{
    int64_t c;
    for (int i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c * (1LL << 16);
    }
}

static void gf_sel(wg_gf p, wg_gf q, int b)
{
    int64_t c = ~(int64_t)(b - 1);
    for (int i = 0; i < 16; i++) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void gf_pack(uint8_t o[32], const wg_gf n)
{
    wg_gf m, t;
    for (int i = 0; i < 16; i++) t[i] = n[i];
    gf_car(t);
    gf_car(t);
    gf_car(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        gf_sel(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2 * i] = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
}

static void gf_unpack(wg_gf o, const uint8_t n[32])
{
    for (int i = 0; i < 16; i++) {
        o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    }
    o[15] &= 0x7fff;
}

static void gf_add(wg_gf o, const wg_gf a, const wg_gf b)
{
    for (int i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static void gf_sub(wg_gf o, const wg_gf a, const wg_gf b)
{
    for (int i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

static void gf_mul(wg_gf o, const wg_gf a, const wg_gf b)
{
    int64_t t[31];
    for (int i = 0; i < 31; i++) t[i] = 0;
    for (int i = 0; i < 16; i++) {
        for (int j = 0; j < 16; j++) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; i++) {
        t[i] += 38 * t[i + 16];
    }
    for (int i = 0; i < 16; i++) o[i] = t[i];
    gf_car(o);
    gf_car(o);
}

static void gf_sqr(wg_gf o, const wg_gf a)
{
    gf_mul(o, a, a);
}

static void gf_inv(wg_gf o, const wg_gf i)
{
    wg_gf c;
    for (int a = 0; a < 16; a++) c[a] = i[a];
    for (int a = 253; a >= 0; a--) {
        gf_sqr(c, c);
        if (a != 2 && a != 4) gf_mul(c, c, i);
    }
    for (int a = 0; a < 16; a++) o[a] = c[a];
}

void tailwg_x25519_clamp(uint8_t k[32])
{
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
}

int tailwg_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32])
{
    uint8_t z[32];
    memcpy(z, scalar, 32);
    tailwg_x25519_clamp(z);

    wg_gf x, a, b, c, d, e, f;
    static const wg_gf k121665 = { 0xdb41, 1 };

    gf_unpack(x, point);
    gf_set_zero(a); a[0] = 1;
    gf_set_zero(b); memcpy(b, x, sizeof(wg_gf));
    gf_set_zero(c);
    gf_set_zero(d); d[0] = 1;

    for (int i = 254; i >= 0; --i) {
        int r = (z[i >> 3] >> (i & 7)) & 1;
        gf_sel(a, b, r);
        gf_sel(c, d, r);
        gf_add(e, a, c);
        gf_sub(a, a, c);
        gf_add(c, b, d);
        gf_sub(b, b, d);
        gf_sqr(d, e);
        gf_sqr(f, a);
        gf_mul(a, c, a);
        gf_mul(c, b, e);
        gf_add(e, a, c);
        gf_sub(a, a, c);
        gf_sqr(b, a);
        gf_sub(c, d, f);
        gf_mul(a, c, k121665);
        gf_add(a, a, d);
        gf_mul(c, c, a);
        gf_mul(a, d, f);
        gf_mul(d, b, x);
        gf_sqr(b, e);
        gf_sel(a, b, r);
        gf_sel(c, d, r);
    }

    gf_inv(c, c);
    gf_mul(a, a, c);
    gf_pack(out, a);

    tailwg_zeroize(z, sizeof(z));
    return tailwg_is_zero32(out) ? -1 : 0;
}

void tailwg_x25519_base(uint8_t out[32], const uint8_t scalar[32])
{
    (void)tailwg_x25519(out, scalar, kX25519BasePoint);
}

int tailwg_generate_keypair(uint8_t priv[TAILWG_KEY_LEN], uint8_t pub[TAILWG_KEY_LEN])
{
    if (!priv || !pub) {
        return -1;
    }
    if (tailwg_random_bytes(priv, TAILWG_KEY_LEN) != 0) {
        return -1;
    }
    tailwg_x25519_clamp(priv);
    tailwg_x25519_base(pub, priv);
    return 0;
}

int tailwg_public_from_private(const uint8_t priv[TAILWG_KEY_LEN], uint8_t pub[TAILWG_KEY_LEN])
{
    if (!priv || !pub) {
        return -1;
    }
    tailwg_x25519_base(pub, priv);
    return 0;
}

/* --- BLAKE2s (RFC 7693) --- */

static const uint32_t kBlake2sIV[8] = {
    0x6A09E667UL, 0xBB67AE85UL, 0x3C6EF372UL, 0xA54FF53AUL,
    0x510E527FUL, 0x9B05688CUL, 0x1F83D9ABUL, 0x5BE0CD19UL
};

static const uint8_t kBlake2sSigma[10][16] = {
    {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
    { 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 },
    { 11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4 },
    {  7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8 },
    {  9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13 },
    {  2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9 },
    { 12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11 },
    { 13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10 },
    {  6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5 },
    { 10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0 }
};

static inline uint32_t rotr32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

static void blake2s_increment_counter(tailwg_blake2s_ctx_t *ctx, uint32_t inc)
{
    ctx->t[0] += inc;
    if (ctx->t[0] < inc) {
        ctx->t[1]++;
    }
}

static void blake2s_compress(tailwg_blake2s_ctx_t *ctx, const uint8_t block[64])
{
    uint32_t m[16];
    uint32_t v[16];

    for (size_t i = 0; i < 16; i++) {
        m[i] = tailwg_load_le32(block + i * 4);
    }
    for (size_t i = 0; i < 8; i++) {
        v[i] = ctx->h[i];
        v[i + 8] = kBlake2sIV[i];
    }
    v[12] ^= ctx->t[0];
    v[13] ^= ctx->t[1];
    v[14] ^= ctx->f[0];
    v[15] ^= ctx->f[1];

#define WG_B2S_G(r, i, a, b, c, d)                       \
    do {                                                 \
        a = a + b + m[kBlake2sSigma[r][2 * (i) + 0]];    \
        d = rotr32(d ^ a, 16);                           \
        c = c + d;                                       \
        b = rotr32(b ^ c, 12);                           \
        a = a + b + m[kBlake2sSigma[r][2 * (i) + 1]];    \
        d = rotr32(d ^ a, 8);                            \
        c = c + d;                                       \
        b = rotr32(b ^ c, 7);                            \
    } while (0)

    for (size_t r = 0; r < 10; r++) {
        WG_B2S_G(r, 0, v[0], v[4], v[8],  v[12]);
        WG_B2S_G(r, 1, v[1], v[5], v[9],  v[13]);
        WG_B2S_G(r, 2, v[2], v[6], v[10], v[14]);
        WG_B2S_G(r, 3, v[3], v[7], v[11], v[15]);
        WG_B2S_G(r, 4, v[0], v[5], v[10], v[15]);
        WG_B2S_G(r, 5, v[1], v[6], v[11], v[12]);
        WG_B2S_G(r, 6, v[2], v[7], v[8],  v[13]);
        WG_B2S_G(r, 7, v[3], v[4], v[9],  v[14]);
    }
#undef WG_B2S_G

    for (size_t i = 0; i < 8; i++) {
        ctx->h[i] ^= v[i] ^ v[i + 8];
    }
}

int tailwg_blake2s_init(tailwg_blake2s_ctx_t *ctx, size_t outlen, const uint8_t *key, size_t keylen)
{
    if (!ctx || outlen == 0 || outlen > 32 || keylen > 32) {
        return -1;
    }
    memset(ctx, 0, sizeof(*ctx));
    memcpy(ctx->h, kBlake2sIV, sizeof(kBlake2sIV));
    ctx->h[0] ^= 0x01010000UL ^ ((uint32_t)keylen << 8) ^ (uint32_t)outlen;
    ctx->outlen = outlen;
    if (keylen > 0) {
        uint8_t block[64];
        memset(block, 0, sizeof(block));
        memcpy(block, key, keylen);
        tailwg_blake2s_update(ctx, block, sizeof(block));
        tailwg_zeroize(block, sizeof(block));
    }
    return 0;
}

void tailwg_blake2s_update(tailwg_blake2s_ctx_t *ctx, const uint8_t *in, size_t inlen)
{
    if (inlen == 0) {
        return;
    }
    while (inlen > 0) {
        if (ctx->buflen == 64) {
            blake2s_increment_counter(ctx, 64);
            blake2s_compress(ctx, ctx->buf);
            ctx->buflen = 0;
        }
        size_t take = 64 - ctx->buflen;
        if (take > inlen) {
            take = inlen;
        }
        memcpy(ctx->buf + ctx->buflen, in, take);
        ctx->buflen += take;
        in += take;
        inlen -= take;
    }
}

void tailwg_blake2s_final(tailwg_blake2s_ctx_t *ctx, uint8_t *out)
{
    blake2s_increment_counter(ctx, (uint32_t)ctx->buflen);
    ctx->f[0] = 0xFFFFFFFFUL;
    if (ctx->buflen < 64) {
        memset(ctx->buf + ctx->buflen, 0, 64 - ctx->buflen);
    }
    blake2s_compress(ctx, ctx->buf);

    uint8_t full[32];
    for (size_t i = 0; i < 8; i++) {
        tailwg_store_le32(full + i * 4, ctx->h[i]);
    }
    memcpy(out, full, ctx->outlen);
    tailwg_zeroize(ctx, sizeof(*ctx));
    tailwg_zeroize(full, sizeof(full));
}

int tailwg_blake2s(uint8_t *out, size_t outlen, const uint8_t *key, size_t keylen, const uint8_t *in, size_t inlen)
{
    tailwg_blake2s_ctx_t ctx;
    if (tailwg_blake2s_init(&ctx, outlen, key, keylen) != 0) {
        return -1;
    }
    if (inlen > 0) {
        tailwg_blake2s_update(&ctx, in, inlen);
    }
    tailwg_blake2s_final(&ctx, out);
    return 0;
}

void tailwg_hmac_blake2s(uint8_t out[32], const uint8_t *key, size_t keylen, const uint8_t *in, size_t inlen)
{
    uint8_t kbuf[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[32];

    memset(kbuf, 0, sizeof(kbuf));
    if (keylen > 64) {
        tailwg_blake2s(kbuf, 32, NULL, 0, key, keylen);
    } else if (keylen > 0) {
        memcpy(kbuf, key, keylen);
    }
    for (size_t i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(kbuf[i] ^ 0x36u);
        opad[i] = (uint8_t)(kbuf[i] ^ 0x5cu);
    }

    tailwg_blake2s_ctx_t ctx;
    tailwg_blake2s_init(&ctx, 32, NULL, 0);
    tailwg_blake2s_update(&ctx, ipad, 64);
    if (inlen > 0) {
        tailwg_blake2s_update(&ctx, in, inlen);
    }
    tailwg_blake2s_final(&ctx, inner);

    tailwg_blake2s_init(&ctx, 32, NULL, 0);
    tailwg_blake2s_update(&ctx, opad, 64);
    tailwg_blake2s_update(&ctx, inner, 32);
    tailwg_blake2s_final(&ctx, out);

    tailwg_zeroize(kbuf, sizeof(kbuf));
    tailwg_zeroize(ipad, sizeof(ipad));
    tailwg_zeroize(opad, sizeof(opad));
    tailwg_zeroize(inner, sizeof(inner));
}

void tailwg_kdf1(uint8_t out1[32], const uint8_t key[32], const uint8_t *input, size_t input_len)
{
    uint8_t prk[32];
    uint8_t b = 1;
    tailwg_hmac_blake2s(prk, key, 32, input, input_len);
    tailwg_hmac_blake2s(out1, prk, 32, &b, 1);
    tailwg_zeroize(prk, sizeof(prk));
}

void tailwg_kdf2(uint8_t out1[32], uint8_t out2[32], const uint8_t key[32], const uint8_t *input, size_t input_len)
{
    uint8_t prk[32];
    uint8_t t[33];
    tailwg_hmac_blake2s(prk, key, 32, input, input_len);
    t[0] = 1;
    tailwg_hmac_blake2s(out1, prk, 32, t, 1);
    memcpy(t, out1, 32);
    t[32] = 2;
    tailwg_hmac_blake2s(out2, prk, 32, t, 33);
    tailwg_zeroize(prk, sizeof(prk));
    tailwg_zeroize(t, sizeof(t));
}

void tailwg_kdf3(uint8_t out1[32], uint8_t out2[32], uint8_t out3[32], const uint8_t key[32], const uint8_t *input, size_t input_len)
{
    uint8_t prk[32];
    uint8_t t[33];
    tailwg_hmac_blake2s(prk, key, 32, input, input_len);
    t[0] = 1;
    tailwg_hmac_blake2s(out1, prk, 32, t, 1);
    memcpy(t, out1, 32);
    t[32] = 2;
    tailwg_hmac_blake2s(out2, prk, 32, t, 33);
    memcpy(t, out2, 32);
    t[32] = 3;
    tailwg_hmac_blake2s(out3, prk, 32, t, 33);
    tailwg_zeroize(prk, sizeof(prk));
    tailwg_zeroize(t, sizeof(t));
}

/* --- ChaCha20 & HChaCha20 (RFC 8439) --- */

static inline uint32_t rotl32(uint32_t x, unsigned n)
{
    return (x << n) | (x >> (32u - n));
}

#define WG_CHACHA_QR(a, b, c, d)         \
    do {                                 \
        a += b; d ^= a; d = rotl32(d, 16); \
        c += d; b ^= c; b = rotl32(b, 12); \
        a += b; d ^= a; d = rotl32(d, 8);  \
        c += d; b ^= c; b = rotl32(b, 7);  \
    } while (0)

static void chacha20_core(uint32_t out[16], const uint32_t in[16])
{
    uint32_t x[16];
    memcpy(x, in, sizeof(x));
    for (int i = 0; i < 10; i++) {
        WG_CHACHA_QR(x[0], x[4], x[8],  x[12]);
        WG_CHACHA_QR(x[1], x[5], x[9],  x[13]);
        WG_CHACHA_QR(x[2], x[6], x[10], x[14]);
        WG_CHACHA_QR(x[3], x[7], x[11], x[15]);
        WG_CHACHA_QR(x[0], x[5], x[10], x[15]);
        WG_CHACHA_QR(x[1], x[6], x[11], x[12]);
        WG_CHACHA_QR(x[2], x[7], x[8],  x[13]);
        WG_CHACHA_QR(x[3], x[4], x[9],  x[14]);
    }
    memcpy(out, x, sizeof(x));
}

static void chacha20_init_state(uint32_t s[16], const uint8_t key[32], uint32_t counter, const uint8_t nonce[12])
{
    s[0] = 0x61707865UL;
    s[1] = 0x3320646eUL;
    s[2] = 0x79622d32UL;
    s[3] = 0x6b206574UL;
    for (int i = 0; i < 8; i++) {
        s[4 + i] = tailwg_load_le32(key + i * 4);
    }
    s[12] = counter;
    s[13] = tailwg_load_le32(nonce);
    s[14] = tailwg_load_le32(nonce + 4);
    s[15] = tailwg_load_le32(nonce + 8);
}

static void chacha20_block(uint8_t out[64], const uint8_t key[32], uint32_t counter, const uint8_t nonce[12])
{
    uint32_t s[16], x[16];
    chacha20_init_state(s, key, counter, nonce);
    chacha20_core(x, s);
    for (int i = 0; i < 16; i++) {
        tailwg_store_le32(out + i * 4, x[i] + s[i]);
    }
    tailwg_zeroize(s, sizeof(s));
    tailwg_zeroize(x, sizeof(x));
}

static void chacha20_xor(uint8_t *dst, const uint8_t *src, size_t len,
                         const uint8_t key[32], uint32_t counter, const uint8_t nonce[12])
{
    uint8_t block[64];
    size_t off = 0;
    while (off < len) {
        chacha20_block(block, key, counter++, nonce);
        size_t take = len - off;
        if (take > 64) {
            take = 64;
        }
        for (size_t i = 0; i < take; i++) {
            dst[off + i] = (uint8_t)(src[off + i] ^ block[i]);
        }
        off += take;
    }
    tailwg_zeroize(block, sizeof(block));
}

void tailwg_hchacha20(uint8_t out[32], const uint8_t key[32], const uint8_t nonce[16])
{
    uint32_t s[16], x[16];
    s[0] = 0x61707865UL;
    s[1] = 0x3320646eUL;
    s[2] = 0x79622d32UL;
    s[3] = 0x6b206574UL;
    for (int i = 0; i < 8; i++) {
        s[4 + i] = tailwg_load_le32(key + i * 4);
    }
    for (int i = 0; i < 4; i++) {
        s[12 + i] = tailwg_load_le32(nonce + i * 4);
    }
    chacha20_core(x, s);
    for (int i = 0; i < 4; i++) {
        tailwg_store_le32(out + i * 4, x[i]);
        tailwg_store_le32(out + 16 + i * 4, x[12 + i]);
    }
    tailwg_zeroize(s, sizeof(s));
    tailwg_zeroize(x, sizeof(x));
}

/* --- Poly1305 (RFC 8439, portable 32-bit / 64-bit 5-limb implementation) --- */

typedef struct wg_poly1305_ctx_s {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    uint8_t buf[16];
    size_t leftover;
} wg_poly1305_ctx_t;

static void poly1305_init(wg_poly1305_ctx_t *st, const uint8_t key[32])
{
    st->r[0] = (tailwg_load_le32(key + 0)) & 0x3ffffffu;
    st->r[1] = (tailwg_load_le32(key + 3) >> 2) & 0x3ffff03u;
    st->r[2] = (tailwg_load_le32(key + 6) >> 4) & 0x3ffc0ffu;
    st->r[3] = (tailwg_load_le32(key + 9) >> 6) & 0x3f03fffu;
    st->r[4] = (tailwg_load_le32(key + 12) >> 8) & 0x00fffffu;
    st->h[0] = st->h[1] = st->h[2] = st->h[3] = st->h[4] = 0;
    st->pad[0] = tailwg_load_le32(key + 16);
    st->pad[1] = tailwg_load_le32(key + 20);
    st->pad[2] = tailwg_load_le32(key + 24);
    st->pad[3] = tailwg_load_le32(key + 28);
    st->leftover = 0;
}

static void poly1305_blocks(wg_poly1305_ctx_t *st, const uint8_t *m, size_t bytes, int is_final)
{
    uint32_t hibit = is_final ? 0u : (1u << 24);
    uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
    uint32_t s1 = r1 * 5u, s2 = r2 * 5u, s3 = r3 * 5u, s4 = r4 * 5u;
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];

    while (bytes >= 16) {
        h0 += (tailwg_load_le32(m + 0)) & 0x3ffffffu;
        h1 += (tailwg_load_le32(m + 3) >> 2) & 0x3ffffffu;
        h2 += (tailwg_load_le32(m + 6) >> 4) & 0x3ffffffu;
        h3 += (tailwg_load_le32(m + 9) >> 6) & 0x3ffffffu;
        h4 += (tailwg_load_le32(m + 12) >> 8) | hibit;

        uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

        uint64_t c;
        c = d0 >> 26; h0 = (uint32_t)d0 & 0x3ffffffu;
        d1 += c; c = d1 >> 26; h1 = (uint32_t)d1 & 0x3ffffffu;
        d2 += c; c = d2 >> 26; h2 = (uint32_t)d2 & 0x3ffffffu;
        d3 += c; c = d3 >> 26; h3 = (uint32_t)d3 & 0x3ffffffu;
        d4 += c; c = d4 >> 26; h4 = (uint32_t)d4 & 0x3ffffffu;
        h0 += (uint32_t)(c * 5u);
        c = h0 >> 26; h0 &= 0x3ffffffu;
        h1 += (uint32_t)c;

        m += 16;
        bytes -= 16;
    }

    st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

static void poly1305_update(wg_poly1305_ctx_t *st, const uint8_t *m, size_t bytes)
{
    if (st->leftover > 0) {
        size_t want = 16 - st->leftover;
        if (want > bytes) want = bytes;
        memcpy(st->buf + st->leftover, m, want);
        bytes -= want;
        m += want;
        st->leftover += want;
        if (st->leftover < 16) return;
        poly1305_blocks(st, st->buf, 16, 0);
        st->leftover = 0;
    }
    if (bytes >= 16) {
        size_t want = bytes & ~((size_t)15);
        poly1305_blocks(st, m, want, 0);
        m += want;
        bytes -= want;
    }
    if (bytes > 0) {
        memcpy(st->buf, m, bytes);
        st->leftover = bytes;
    }
}

static void poly1305_pad16(wg_poly1305_ctx_t *st, size_t len)
{
    static const uint8_t zeros[16] = { 0 };
    size_t rem = len & 15u;
    if (rem != 0) {
        poly1305_update(st, zeros, 16u - rem);
    }
}

static void poly1305_final(wg_poly1305_ctx_t *st, uint8_t mac[16])
{
    if (st->leftover > 0) {
        size_t i = st->leftover;
        st->buf[i++] = 1;
        while (i < 16) st->buf[i++] = 0;
        poly1305_blocks(st, st->buf, 16, 1);
    }

    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    uint32_t c;
    c = h1 >> 26; h1 &= 0x3ffffffu;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffffu;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffffu;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffffu;
    h0 += c * 5u; c = h0 >> 26; h0 &= 0x3ffffffu;
    h1 += c;

    uint32_t g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x3ffffffu;
    uint32_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x3ffffffu;
    uint32_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x3ffffffu;
    uint32_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x3ffffffu;
    uint32_t g4 = h4 + c - (1u << 26);

    uint32_t mask = (g4 >> 31) - 1u;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    h0 = (h0) | (h1 << 26);
    h1 = (h1 >> 6) | (h2 << 20);
    h2 = (h2 >> 12) | (h3 << 14);
    h3 = (h3 >> 18) | (h4 << 8);

    uint64_t f;
    f = (uint64_t)h0 + st->pad[0]; h0 = (uint32_t)f;
    f = (uint64_t)h1 + st->pad[1] + (f >> 32); h1 = (uint32_t)f;
    f = (uint64_t)h2 + st->pad[2] + (f >> 32); h2 = (uint32_t)f;
    f = (uint64_t)h3 + st->pad[3] + (f >> 32); h3 = (uint32_t)f;

    tailwg_store_le32(mac + 0, h0);
    tailwg_store_le32(mac + 4, h1);
    tailwg_store_le32(mac + 8, h2);
    tailwg_store_le32(mac + 12, h3);

    tailwg_zeroize(st, sizeof(*st));
}

static void poly1305_aead_tag(uint8_t tag[16], const uint8_t poly_key[32],
                              const uint8_t *ad, size_t ad_len,
                              const uint8_t *ct, size_t ct_len)
{
    wg_poly1305_ctx_t st;
    uint8_t lens[16];
    poly1305_init(&st, poly_key);
    if (ad_len > 0) {
        poly1305_update(&st, ad, ad_len);
        poly1305_pad16(&st, ad_len);
    }
    if (ct_len > 0) {
        poly1305_update(&st, ct, ct_len);
        poly1305_pad16(&st, ct_len);
    }
    tailwg_store_le64(lens, (uint64_t)ad_len);
    tailwg_store_le64(lens + 8, (uint64_t)ct_len);
    poly1305_update(&st, lens, 16);
    poly1305_final(&st, tag);
}

void tailwg_wg_nonce(uint8_t nonce[12], uint64_t counter)
{
    nonce[0] = nonce[1] = nonce[2] = nonce[3] = 0;
    tailwg_store_le64(nonce + 4, counter);
}

void tailwg_aead_encrypt(uint8_t *dst,
                         const uint8_t key[32],
                         const uint8_t nonce[12],
                         const uint8_t *plain, size_t plain_len,
                         const uint8_t *ad, size_t ad_len)
{
    uint8_t poly_block[64];
    chacha20_block(poly_block, key, 0, nonce);
    if (plain_len > 0) {
        chacha20_xor(dst, plain, plain_len, key, 1, nonce);
    }
    poly1305_aead_tag(dst + plain_len, poly_block, ad, ad_len, dst, plain_len);
    tailwg_zeroize(poly_block, sizeof(poly_block));
}

int tailwg_aead_decrypt(uint8_t *dst,
                        const uint8_t key[32],
                        const uint8_t nonce[12],
                        const uint8_t *ct, size_t ct_len,
                        const uint8_t *ad, size_t ad_len)
{
    if (ct_len < 16) {
        return -1;
    }
    size_t plain_len = ct_len - 16;
    uint8_t poly_block[64];
    uint8_t expected[16];
    chacha20_block(poly_block, key, 0, nonce);
    poly1305_aead_tag(expected, poly_block, ad, ad_len, ct, plain_len);
    int ok = tailwg_const_eq(expected, ct + plain_len, 16);
    tailwg_zeroize(expected, sizeof(expected));
    if (!ok) {
        tailwg_zeroize(poly_block, sizeof(poly_block));
        return -1;
    }
    if (plain_len > 0 && dst) {
        chacha20_xor(dst, ct, plain_len, key, 1, nonce);
    }
    tailwg_zeroize(poly_block, sizeof(poly_block));
    return 0;
}

void tailwg_xaead_encrypt(uint8_t *dst,
                          const uint8_t key[32],
                          const uint8_t nonce[24],
                          const uint8_t *plain, size_t plain_len,
                          const uint8_t *ad, size_t ad_len)
{
    uint8_t subkey[32];
    uint8_t subnonce[12];
    tailwg_hchacha20(subkey, key, nonce);
    subnonce[0] = subnonce[1] = subnonce[2] = subnonce[3] = 0;
    memcpy(subnonce + 4, nonce + 16, 8);
    tailwg_aead_encrypt(dst, subkey, subnonce, plain, plain_len, ad, ad_len);
    tailwg_zeroize(subkey, sizeof(subkey));
}

int tailwg_xaead_decrypt(uint8_t *dst,
                         const uint8_t key[32],
                         const uint8_t nonce[24],
                         const uint8_t *ct, size_t ct_len,
                         const uint8_t *ad, size_t ad_len)
{
    uint8_t subkey[32];
    uint8_t subnonce[12];
    tailwg_hchacha20(subkey, key, nonce);
    subnonce[0] = subnonce[1] = subnonce[2] = subnonce[3] = 0;
    memcpy(subnonce + 4, nonce + 16, 8);
    int rc = tailwg_aead_decrypt(dst, subkey, subnonce, ct, ct_len, ad, ad_len);
    tailwg_zeroize(subkey, sizeof(subkey));
    return rc;
}

/* --- Strict Base64 for 32-byte WireGuard keys (44 chars + '\0') --- */

static const char kB64Table[65] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int b64_val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a' + 26);
    if (c >= '0' && c <= '9') return (int)(c - '0' + 52);
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int tailwg_key_to_base64(const uint8_t key[TAILWG_KEY_LEN], char out[TAILWG_B64_KEY_LEN])
{
    if (!key || !out) {
        return -1;
    }
    size_t o = 0;
    for (size_t i = 0; i < 30; i += 3) {
        uint32_t v = ((uint32_t)key[i] << 16) | ((uint32_t)key[i + 1] << 8) | (uint32_t)key[i + 2];
        out[o++] = kB64Table[(v >> 18) & 63u];
        out[o++] = kB64Table[(v >> 12) & 63u];
        out[o++] = kB64Table[(v >> 6) & 63u];
        out[o++] = kB64Table[v & 63u];
    }
    uint32_t tail = ((uint32_t)key[30] << 16) | ((uint32_t)key[31] << 8);
    out[o++] = kB64Table[(tail >> 18) & 63u];
    out[o++] = kB64Table[(tail >> 12) & 63u];
    out[o++] = kB64Table[(tail >> 6) & 63u];
    out[o++] = '=';
    out[o] = '\0';
    return 0;
}

int tailwg_key_from_base64(const char *b64, uint8_t key[TAILWG_KEY_LEN])
{
    if (!b64 || !key) {
        return -1;
    }
    size_t len = strlen(b64);
    if (len != 44 || b64[43] != '=') {
        return -1;
    }
    size_t o = 0;
    for (size_t i = 0; i < 40; i += 4) {
        int a = b64_val((unsigned char)b64[i]);
        int b = b64_val((unsigned char)b64[i + 1]);
        int c = b64_val((unsigned char)b64[i + 2]);
        int d = b64_val((unsigned char)b64[i + 3]);
        if (a < 0 || b < 0 || c < 0 || d < 0) return -1;
        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6) | (uint32_t)d;
        key[o++] = (uint8_t)((v >> 16) & 0xffu);
        key[o++] = (uint8_t)((v >> 8) & 0xffu);
        key[o++] = (uint8_t)(v & 0xffu);
    }
    int a = b64_val((unsigned char)b64[40]);
    int b = b64_val((unsigned char)b64[41]);
    int c = b64_val((unsigned char)b64[42]);
    if (a < 0 || b < 0 || c < 0 || (c & 3) != 0) return -1;
    uint32_t tail = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6);
    key[o++] = (uint8_t)((tail >> 16) & 0xffu);
    key[o++] = (uint8_t)((tail >> 8) & 0xffu);
    return 0;
}
