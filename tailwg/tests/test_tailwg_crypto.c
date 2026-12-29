#include "tailwg.h"
#include "tailwg_crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t hex_decode(const char *hex, uint8_t *out, size_t max_out)
{
    size_t len = strlen(hex);
    if (len % 2 != 0 || len / 2 > max_out) {
        fprintf(stderr, "bad hex length\n");
        exit(1);
    }
    for (size_t i = 0; i < len / 2; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            fprintf(stderr, "bad hex char\n");
            exit(1);
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return len / 2;
}

#define CHECK(cond, msg) do { if (!(cond)) { fprintf(stderr, "FAIL: %s\n", msg); return 1; } } while (0)

static int test_x25519(void)
{
    /* RFC 7748 Section 6.1 */
    uint8_t alice_priv[32], alice_pub_exp[32], bob_priv[32], bob_pub_exp[32], ss_exp[32];
    hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", alice_priv, 32);
    hex_decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", alice_pub_exp, 32);
    hex_decode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", bob_priv, 32);
    hex_decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", bob_pub_exp, 32);
    hex_decode("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", ss_exp, 32);

    uint8_t alice_pub[32], bob_pub[32], ss1[32], ss2[32];
    tailwg_x25519_base(alice_pub, alice_priv);
    tailwg_x25519_base(bob_pub, bob_priv);
    CHECK(memcmp(alice_pub, alice_pub_exp, 32) == 0, "X25519 alice pub mismatch");
    CHECK(memcmp(bob_pub, bob_pub_exp, 32) == 0, "X25519 bob pub mismatch");
    CHECK(tailwg_x25519(ss1, alice_priv, bob_pub) == 0, "X25519 alice->bob failed");
    CHECK(tailwg_x25519(ss2, bob_priv, alice_pub) == 0, "X25519 bob->alice failed");
    CHECK(memcmp(ss1, ss_exp, 32) == 0, "X25519 shared secret mismatch (alice)");
    CHECK(memcmp(ss2, ss_exp, 32) == 0, "X25519 shared secret mismatch (bob)");

    /* Low-order point must fail (all-zero output) */
    uint8_t zero[32] = { 0 };
    CHECK(tailwg_x25519(ss1, alice_priv, zero) != 0, "X25519 should reject zero point");
    return 0;
}

static int test_blake2s(void)
{
    /* RFC 7693 Appendix A: BLAKE2s("abc", 32) */
    uint8_t expected[32], out[32];
    hex_decode("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982", expected, 32);
    CHECK(tailwg_blake2s(out, 32, NULL, 0, (const uint8_t *)"abc", 3) == 0, "blake2s abc failed");
    CHECK(memcmp(out, expected, 32) == 0, "blake2s abc mismatch");

    /* Empty string */
    hex_decode("69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9", expected, 32);
    CHECK(tailwg_blake2s(out, 32, NULL, 0, NULL, 0) == 0, "blake2s empty failed");
    CHECK(memcmp(out, expected, 32) == 0, "blake2s empty mismatch");

    /* Keyed BLAKE2s-128 */
    uint8_t key[32];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)i;
    uint8_t tag1[16], tag2[16];
    CHECK(tailwg_blake2s(tag1, 16, key, 32, (const uint8_t *)"wireguard", 9) == 0, "keyed blake2s 1 failed");
    key[0] ^= 1;
    CHECK(tailwg_blake2s(tag2, 16, key, 32, (const uint8_t *)"wireguard", 9) == 0, "keyed blake2s 2 failed");
    CHECK(memcmp(tag1, tag2, 16) != 0, "keyed blake2s should depend on key");
    return 0;
}

static int test_aead(void)
{
    /* RFC 8439 Section 2.8.2 */
    uint8_t key[32], nonce[12], aad[12], pt[114], ct_exp[114], tag_exp[16];
    hex_decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", key, 32);
    hex_decode("070000004041424344454647", nonce, 12);
    hex_decode("50515253c0c1c2c3c4c5c6c7", aad, 12);
    const char *msg =
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    CHECK(strlen(msg) == 114, "RFC 8439 msg len");
    memcpy(pt, msg, 114);
    hex_decode(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116",
        ct_exp, 114);
    hex_decode("1ae10b594f09e26a7e902ecbd0600691", tag_exp, 16);

    uint8_t out[114 + 16];
    tailwg_aead_encrypt(out, key, nonce, pt, 114, aad, 12);
    CHECK(memcmp(out, ct_exp, 114) == 0, "RFC 8439 ciphertext mismatch");
    CHECK(memcmp(out + 114, tag_exp, 16) == 0, "RFC 8439 tag mismatch");

    uint8_t dec[114];
    CHECK(tailwg_aead_decrypt(dec, key, nonce, out, sizeof(out), aad, 12) == 0, "RFC 8439 decrypt failed");
    CHECK(memcmp(dec, pt, 114) == 0, "RFC 8439 plaintext mismatch");

    /* Tamper check */
    out[50] ^= 0x01;
    CHECK(tailwg_aead_decrypt(dec, key, nonce, out, sizeof(out), aad, 12) != 0, "AEAD must reject tampered ct");

    /* XChaCha20-Poly1305 round-trip */
    uint8_t xnonce[24];
    for (int i = 0; i < 24; i++) xnonce[i] = (uint8_t)(i + 1);
    uint8_t xplain[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    uint8_t xad[16] = { 0xaa };
    uint8_t xct[32], xdec[16];
    tailwg_xaead_encrypt(xct, key, xnonce, xplain, 16, xad, 16);
    CHECK(tailwg_xaead_decrypt(xdec, key, xnonce, xct, 32, xad, 16) == 0, "XAEAD decrypt failed");
    CHECK(memcmp(xdec, xplain, 16) == 0, "XAEAD plaintext mismatch");
    xct[20] ^= 0x80;
    CHECK(tailwg_xaead_decrypt(xdec, key, xnonce, xct, 32, xad, 16) != 0, "XAEAD must reject tampered tag");
    return 0;
}

static int test_base64(void)
{
    uint8_t priv[32], pub[32], decoded[32];
    char b64[TAILWG_B64_KEY_LEN];
    CHECK(tailwg_generate_keypair(priv, pub) == 0, "keygen failed");
    CHECK(tailwg_key_to_base64(pub, b64) == 0, "b64 encode failed");
    CHECK(strlen(b64) == 44 && b64[43] == '=', "b64 length check");
    CHECK(tailwg_key_from_base64(b64, decoded) == 0, "b64 decode failed");
    CHECK(memcmp(pub, decoded, 32) == 0, "b64 round-trip mismatch");
    CHECK(tailwg_key_from_base64("short", decoded) != 0, "b64 must reject short");
    b64[0] = '$';
    CHECK(tailwg_key_from_base64(b64, decoded) != 0, "b64 must reject invalid char");
    return 0;
}

int main(void)
{
    if (test_x25519() != 0) return 1;
    if (test_blake2s() != 0) return 1;
    if (test_aead() != 0) return 1;
    if (test_base64() != 0) return 1;
    printf("test_tailwg_crypto: ALL PASSED\n");
    return 0;
}
