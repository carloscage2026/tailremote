#include "tailwg.h"
#include "tailwg_platform.h"
#include "tailwg_crypto.h"

#include <stdlib.h>
#include <string.h>

/* WireGuard Protocol Constants (whitepaper Section 5.4 & 6) */
#define WG_MSG_INITIATION   1u
#define WG_MSG_RESPONSE     2u
#define WG_MSG_COOKIE_REPLY 3u
#define WG_MSG_TRANSPORT    4u

#define WG_INITIATION_SIZE  148u
#define WG_RESPONSE_SIZE    92u
#define WG_COOKIE_SIZE      64u
#define WG_TRANSPORT_HDR    16u
#define WG_TAG_SIZE         16u
#define WG_MAX_IP_PACKET    2048u
#define WG_MAX_PENDING_PKTS 32u

#define WG_REKEY_AFTER_TIME_MS      120000ULL
#define WG_REJECT_AFTER_TIME_MS     180000ULL
#define WG_REKEY_TIMEOUT_MS         5000ULL
#define WG_KEEPALIVE_TIMEOUT_MS     10000ULL
#define WG_COOKIE_LIFETIME_MS       120000ULL
#define WG_REKEY_AFTER_MESSAGES     (1ULL << 60)
#define WG_REJECT_AFTER_MESSAGES    ((uint64_t)-1 - 4096ULL)

#define WG_REPLAY_WINDOW_SIZE 2048u
#define WG_REPLAY_WORDS       (WG_REPLAY_WINDOW_SIZE / 64u)

static const char kWgConstruction[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
static const char kWgIdentifier[]   = "WireGuard v1 zx2c4 Jason@zx2c4.com";
static const char kWgLabelMac1[]    = "mac1----";
static const char kWgLabelCookie[]  = "cookie--";

typedef struct wg_replay_s {
    uint64_t counter;
    uint64_t backtrack[WG_REPLAY_WORDS];
    int initialized;
} wg_replay_t;

typedef struct wg_keypair_s {
    int valid;
    int is_initiator;
    uint32_t local_index;
    uint32_t remote_index;
    uint8_t send_key[32];
    uint8_t recv_key[32];
    uint64_t send_nonce;
    uint64_t created_ms;
    wg_replay_t replay;
} wg_keypair_t;

typedef struct wg_pending_pkt_s {
    uint8_t data[WG_MAX_IP_PACKET];
    size_t len;
} wg_pending_pkt_t;

typedef struct wg_handshake_state_s {
    int valid_init;
    uint32_t local_index;
    uint8_t ephemeral_priv[32];
    uint8_t ephemeral_pub[32];
    uint8_t hash[32];
    uint8_t chaining[32];
    uint64_t sent_ms;
    uint8_t last_mac1[16];
} wg_handshake_state_t;

typedef struct wg_peer_s {
    tailwg_peer_config_t cfg;
    uint8_t precomputed_ss[32];
    int has_precomputed_ss;
    uint8_t mac1_key[32];
    uint8_t cookie_key[32];

    tailwg_endpoint_t endpoint;
    uint8_t last_tai64n[12];
    int has_tai64n;

    uint8_t received_cookie[16];
    uint64_t cookie_received_ms;
    int has_cookie;

    wg_handshake_state_t hs;
    wg_keypair_t cur;
    wg_keypair_t prev;
    wg_keypair_t next;

    uint64_t last_handshake_ms;
    uint64_t last_sent_data_ms;
    uint64_t last_recv_data_ms;
    uint64_t last_sent_any_ms;
    uint64_t last_rekey_attempt_ms;
    uint64_t rx_bytes;
    uint64_t tx_bytes;

    int pending_head;
    int pending_tail;
    int pending_count;
    wg_pending_pkt_t pending[WG_MAX_PENDING_PKTS];
} wg_peer_t;

struct tailwg_engine_s {
    tailwg_config_t cfg;
    tailwg_engine_callbacks_t cbs;
    uint8_t static_priv[32];
    uint8_t static_pub[32];
    uint8_t initial_chain[32];
    uint8_t initial_hash[32];
    uint8_t my_mac1_key[32];
    uint8_t my_cookie_key[32];
    wg_peer_t peers[TAILWG_MAX_PEERS];
    size_t peer_count;
    uint32_t next_index_hint;
};

static void wg_mix_hash(uint8_t h[32], const uint8_t *in, size_t len)
{
    tailwg_blake2s_ctx_t ctx;
    tailwg_blake2s_init(&ctx, 32, NULL, 0);
    tailwg_blake2s_update(&ctx, h, 32);
    if (len > 0) {
        tailwg_blake2s_update(&ctx, in, len);
    }
    tailwg_blake2s_final(&ctx, h);
}

static void wg_mac(uint8_t out[16], const uint8_t key[32], const uint8_t *msg, size_t msg_len)
{
    tailwg_blake2s(out, 16, key, 32, msg, msg_len);
}

static void wg_derive_label_key(uint8_t out[32], const char *label, const uint8_t pub[32])
{
    tailwg_blake2s_ctx_t ctx;
    tailwg_blake2s_init(&ctx, 32, NULL, 0);
    tailwg_blake2s_update(&ctx, (const uint8_t *)label, strlen(label));
    tailwg_blake2s_update(&ctx, pub, 32);
    tailwg_blake2s_final(&ctx, out);
}

static void wg_keypair_clear(wg_keypair_t *kp)
{
    tailwg_zeroize(kp, sizeof(*kp));
}

static void wg_handshake_clear(wg_handshake_state_t *hs)
{
    tailwg_zeroize(hs, sizeof(*hs));
}

static uint32_t wg_alloc_index(tailwg_engine_t *eng)
{
    uint32_t idx = 0;
    for (int tries = 0; tries < 64; tries++) {
        if (tailwg_random_bytes((uint8_t *)&idx, 4) != 0) {
            idx = ++eng->next_index_hint;
        }
        if (idx == 0) continue;
        int clash = 0;
        for (size_t i = 0; i < eng->peer_count; i++) {
            const wg_peer_t *p = &eng->peers[i];
            if ((p->hs.valid_init && p->hs.local_index == idx) ||
                (p->cur.valid && p->cur.local_index == idx) ||
                (p->prev.valid && p->prev.local_index == idx) ||
                (p->next.valid && p->next.local_index == idx)) {
                clash = 1;
                break;
            }
        }
        if (!clash) return idx;
    }
    return ++eng->next_index_hint ? eng->next_index_hint : 1u;
}

static int replay_check_and_update(wg_replay_t *r, uint64_t counter)
{
    if (counter >= WG_REJECT_AFTER_MESSAGES) {
        return 0;
    }
    if (!r->initialized) {
        memset(r->backtrack, 0, sizeof(r->backtrack));
        r->counter = counter;
        r->backtrack[0] = 1ULL;
        r->initialized = 1;
        return 1;
    }
    if (counter > r->counter) {
        uint64_t diff = counter - r->counter;
        if (diff >= WG_REPLAY_WINDOW_SIZE) {
            memset(r->backtrack, 0, sizeof(r->backtrack));
        } else {
            uint64_t word_shift = diff / 64u;
            uint64_t bit_shift = diff % 64u;
            if (word_shift > 0) {
                for (int i = (int)WG_REPLAY_WORDS - 1; i >= 0; i--) {
                    r->backtrack[i] = (i >= (int)word_shift) ? r->backtrack[i - (int)word_shift] : 0ULL;
                }
            }
            if (bit_shift > 0) {
                for (int i = (int)WG_REPLAY_WORDS - 1; i > 0; i--) {
                    r->backtrack[i] = (r->backtrack[i] << bit_shift) | (r->backtrack[i - 1] >> (64u - bit_shift));
                }
                r->backtrack[0] <<= bit_shift;
            }
        }
        r->counter = counter;
        r->backtrack[0] |= 1ULL;
        return 1;
    }
    uint64_t diff = r->counter - counter;
    if (diff >= WG_REPLAY_WINDOW_SIZE) {
        return 0;
    }
    uint64_t word_idx = diff / 64u;
    uint64_t bit_idx = diff % 64u;
    uint64_t mask = 1ULL << bit_idx;
    if (r->backtrack[word_idx] & mask) {
        return 0;
    }
    r->backtrack[word_idx] |= mask;
    return 1;
}

static int cidr_match(const tailwg_cidr_t *cidr, uint32_t ip_be)
{
    if (cidr->prefix_len == 0) return 1;
    uint32_t mask = 0xFFFFFFFFu << (32u - cidr->prefix_len);
    return (ntohl(ip_be) & mask) == (ntohl(cidr->ip_be) & mask);
}

static int find_peer_for_dst_ip(const tailwg_engine_t *eng, uint32_t dst_ip_be)
{
    int best_peer = -1;
    int best_prefix = -1;
    for (size_t i = 0; i < eng->peer_count; i++) {
        const wg_peer_t *p = &eng->peers[i];
        for (size_t j = 0; j < p->cfg.allowed_ip_count; j++) {
            if (cidr_match(&p->cfg.allowed_ips[j], dst_ip_be)) {
                int pref = (int)p->cfg.allowed_ips[j].prefix_len;
                if (pref > best_prefix) {
                    best_prefix = pref;
                    best_peer = (int)i;
                }
            }
        }
    }
    return best_peer;
}

static int peer_allows_src_ip(const wg_peer_t *peer, uint32_t src_ip_be)
{
    for (size_t j = 0; j < peer->cfg.allowed_ip_count; j++) {
        if (cidr_match(&peer->cfg.allowed_ips[j], src_ip_be)) {
            return 1;
        }
    }
    return 0;
}

static void pending_push(wg_peer_t *peer, const uint8_t *ip_pkt, size_t len)
{
    if (len == 0 || len > WG_MAX_IP_PACKET) return;
    if (peer->pending_count == (int)WG_MAX_PENDING_PKTS) {
        /* Drop oldest */
        peer->pending_head = (peer->pending_head + 1) % (int)WG_MAX_PENDING_PKTS;
        peer->pending_count--;
    }
    wg_pending_pkt_t *slot = &peer->pending[peer->pending_tail];
    memcpy(slot->data, ip_pkt, len);
    slot->len = len;
    peer->pending_tail = (peer->pending_tail + 1) % (int)WG_MAX_PENDING_PKTS;
    peer->pending_count++;
}

static void send_transport_packet(tailwg_engine_t *eng, wg_peer_t *peer, const uint8_t *ip_pkt, size_t len, uint64_t now_ms)
{
    if (!peer->cur.valid || !peer->endpoint.valid) return;
    if (peer->cur.send_nonce >= WG_REJECT_AFTER_MESSAGES) return;
    if (now_ms >= peer->cur.created_ms && (now_ms - peer->cur.created_ms) >= WG_REJECT_AFTER_TIME_MS) return;

    /* WireGuard pads plaintext IPv4 packets up to a multiple of 16 bytes (capped at MTU). */
    size_t padded_len = len;
    if (len > 0) {
        size_t rem = len & 15u;
        if (rem != 0) {
            padded_len = len + (16u - rem);
            if (padded_len > WG_MAX_IP_PACKET) {
                padded_len = WG_MAX_IP_PACKET;
            }
        }
    }

    uint8_t out[WG_TRANSPORT_HDR + WG_MAX_IP_PACKET + WG_TAG_SIZE];
    uint8_t plain[WG_MAX_IP_PACKET];
    if (padded_len > 0) {
        if (len > 0) memcpy(plain, ip_pkt, len);
        if (padded_len > len) memset(plain + len, 0, padded_len - len);
    }

    uint64_t counter = peer->cur.send_nonce++;
    tailwg_store_le32(out + 0, WG_MSG_TRANSPORT);
    tailwg_store_le32(out + 4, peer->cur.remote_index);
    tailwg_store_le64(out + 8, counter);

    uint8_t nonce[12];
    tailwg_wg_nonce(nonce, counter);
    tailwg_aead_encrypt(out + WG_TRANSPORT_HDR, peer->cur.send_key, nonce, plain, padded_len, NULL, 0);
    tailwg_zeroize(plain, padded_len);

    size_t total = WG_TRANSPORT_HDR + padded_len + WG_TAG_SIZE;
    peer->tx_bytes += len;
    peer->last_sent_any_ms = now_ms;
    if (len > 0) {
        peer->last_sent_data_ms = now_ms;
    }
    if (eng->cbs.on_send_udp) {
        eng->cbs.on_send_udp(eng->cbs.user_data, &peer->endpoint, out, total);
    }
}

static void flush_pending(tailwg_engine_t *eng, wg_peer_t *peer, uint64_t now_ms)
{
    while (peer->pending_count > 0 && peer->cur.valid && peer->endpoint.valid) {
        wg_pending_pkt_t *slot = &peer->pending[peer->pending_head];
        send_transport_packet(eng, peer, slot->data, slot->len, now_ms);
        peer->pending_head = (peer->pending_head + 1) % (int)WG_MAX_PENDING_PKTS;
        peer->pending_count--;
    }
}

static void install_keypair_initiator(wg_peer_t *peer, const wg_keypair_t *kp)
{
    wg_keypair_clear(&peer->prev);
    if (!peer->cur.valid && peer->next.valid) {
        peer->prev = peer->next;
        wg_keypair_clear(&peer->next);
    } else {
        peer->prev = peer->cur;
    }
    peer->cur = *kp;
}

static void install_keypair_responder_next(wg_peer_t *peer, const wg_keypair_t *kp)
{
    wg_keypair_clear(&peer->next);
    peer->next = *kp;
}

static void promote_next_keypair(wg_peer_t *peer)
{
    if (!peer->next.valid) return;
    wg_keypair_clear(&peer->prev);
    peer->prev = peer->cur;
    peer->cur = peer->next;
    wg_keypair_clear(&peer->next);
}

static void send_handshake_initiation(tailwg_engine_t *eng, wg_peer_t *peer, uint64_t now_ms)
{
    if (!peer->endpoint.valid) return;

    uint8_t msg[WG_INITIATION_SIZE];
    memset(msg, 0, sizeof(msg));

    uint8_t c[32], h[32];
    memcpy(c, eng->initial_chain, 32);
    memcpy(h, eng->initial_hash, 32);
    wg_mix_hash(h, peer->cfg.public_key, 32);

    uint8_t e_priv[32], e_pub[32];
    if (tailwg_generate_keypair(e_priv, e_pub) != 0) return;

    uint32_t sender_idx = wg_alloc_index(eng);
    tailwg_store_le32(msg + 0, WG_MSG_INITIATION);
    tailwg_store_le32(msg + 4, sender_idx);
    memcpy(msg + 8, e_pub, 32);

    tailwg_kdf1(c, c, e_pub, 32);
    wg_mix_hash(h, e_pub, 32);

    uint8_t ss[32], k[32];
    uint8_t nonce0[12];
    tailwg_wg_nonce(nonce0, 0);

    if (tailwg_x25519(ss, e_priv, peer->cfg.public_key) != 0) {
        tailwg_zeroize(e_priv, 32);
        return;
    }
    tailwg_kdf2(c, k, c, ss, 32);
    tailwg_aead_encrypt(msg + 40, k, nonce0, eng->static_pub, 32, h, 32);
    wg_mix_hash(h, msg + 40, 48);

    if (!peer->has_precomputed_ss) {
        tailwg_zeroize(e_priv, 32);
        tailwg_zeroize(ss, 32);
        tailwg_zeroize(k, 32);
        return;
    }
    tailwg_kdf2(c, k, c, peer->precomputed_ss, 32);

    uint8_t tai[12];
    tailwg_tai64n_now(tai);
    tailwg_aead_encrypt(msg + 88, k, nonce0, tai, 12, h, 32);
    wg_mix_hash(h, msg + 88, 28);

    wg_mac(msg + 116, peer->mac1_key, msg, 116);
    if (peer->has_cookie && now_ms >= peer->cookie_received_ms &&
        (now_ms - peer->cookie_received_ms) < WG_COOKIE_LIFETIME_MS) {
        wg_mac(msg + 132, peer->received_cookie, msg, 132);
    }

    wg_handshake_clear(&peer->hs);
    peer->hs.valid_init = 1;
    peer->hs.local_index = sender_idx;
    memcpy(peer->hs.ephemeral_priv, e_priv, 32);
    memcpy(peer->hs.ephemeral_pub, e_pub, 32);
    memcpy(peer->hs.hash, h, 32);
    memcpy(peer->hs.chaining, c, 32);
    peer->hs.sent_ms = now_ms;
    memcpy(peer->hs.last_mac1, msg + 116, 16);

    peer->last_rekey_attempt_ms = now_ms;
    peer->last_sent_any_ms = now_ms;

    tailwg_zeroize(e_priv, 32);
    tailwg_zeroize(ss, 32);
    tailwg_zeroize(k, 32);
    tailwg_zeroize(c, 32);
    tailwg_zeroize(h, 32);

    if (eng->cbs.on_send_udp) {
        eng->cbs.on_send_udp(eng->cbs.user_data, &peer->endpoint, msg, sizeof(msg));
    }
}

static int verify_mac1(const uint8_t my_mac1_key[32], const uint8_t *msg, size_t mac1_off)
{
    uint8_t expected[16];
    wg_mac(expected, my_mac1_key, msg, mac1_off);
    int ok = tailwg_const_eq(expected, msg + mac1_off, 16);
    tailwg_zeroize(expected, sizeof(expected));
    return ok;
}

static void handle_initiation(tailwg_engine_t *eng, const uint8_t *msg, size_t len, const tailwg_endpoint_t *src, uint64_t now_ms)
{
    if (len != WG_INITIATION_SIZE) return;
    if (!verify_mac1(eng->my_mac1_key, msg, 116)) return;

    uint32_t sender_idx = tailwg_load_le32(msg + 4);
    const uint8_t *re_pub = msg + 8;

    uint8_t c[32], h[32];
    memcpy(c, eng->initial_chain, 32);
    memcpy(h, eng->initial_hash, 32);
    wg_mix_hash(h, eng->static_pub, 32);
    tailwg_kdf1(c, c, re_pub, 32);
    wg_mix_hash(h, re_pub, 32);

    uint8_t ss[32], k[32], peer_static[32];
    uint8_t nonce0[12];
    tailwg_wg_nonce(nonce0, 0);

    if (tailwg_x25519(ss, eng->static_priv, re_pub) != 0) return;
    tailwg_kdf2(c, k, c, ss, 32);
    if (tailwg_aead_decrypt(peer_static, k, nonce0, msg + 40, 48, h, 32) != 0) {
        tailwg_zeroize(ss, 32);
        tailwg_zeroize(k, 32);
        return;
    }
    wg_mix_hash(h, msg + 40, 48);

    wg_peer_t *peer = NULL;
    for (size_t i = 0; i < eng->peer_count; i++) {
        if (tailwg_const_eq(eng->peers[i].cfg.public_key, peer_static, 32)) {
            peer = &eng->peers[i];
            break;
        }
    }
    if (!peer || !peer->has_precomputed_ss) {
        tailwg_zeroize(ss, 32);
        tailwg_zeroize(k, 32);
        return;
    }

    tailwg_kdf2(c, k, c, peer->precomputed_ss, 32);
    uint8_t tai[12];
    if (tailwg_aead_decrypt(tai, k, nonce0, msg + 88, 28, h, 32) != 0) {
        tailwg_zeroize(ss, 32);
        tailwg_zeroize(k, 32);
        return;
    }
    wg_mix_hash(h, msg + 88, 28);

    /* Anti-replay: timestamp must be strictly greater than last accepted TAI64N for this peer. */
    if (peer->has_tai64n && memcmp(tai, peer->last_tai64n, 12) <= 0) {
        tailwg_zeroize(ss, 32);
        tailwg_zeroize(k, 32);
        return;
    }
    memcpy(peer->last_tai64n, tai, 12);
    peer->has_tai64n = 1;
    if (src && src->valid) {
        peer->endpoint = *src;
    }

    /* Build Type 2 Handshake Response */
    uint8_t resp[WG_RESPONSE_SIZE];
    memset(resp, 0, sizeof(resp));

    uint8_t e_priv[32], e_pub[32];
    if (tailwg_generate_keypair(e_priv, e_pub) != 0) {
        tailwg_zeroize(ss, 32);
        tailwg_zeroize(k, 32);
        return;
    }

    uint32_t my_idx = wg_alloc_index(eng);
    tailwg_store_le32(resp + 0, WG_MSG_RESPONSE);
    tailwg_store_le32(resp + 4, my_idx);
    tailwg_store_le32(resp + 8, sender_idx);
    memcpy(resp + 12, e_pub, 32);

    tailwg_kdf1(c, c, e_pub, 32);
    wg_mix_hash(h, e_pub, 32);

    if (tailwg_x25519(ss, e_priv, re_pub) != 0) goto out_cleanup;
    tailwg_kdf1(c, c, ss, 32);

    if (tailwg_x25519(ss, e_priv, peer->cfg.public_key) != 0) goto out_cleanup;
    tailwg_kdf1(c, c, ss, 32);

    static const uint8_t kZeroPsk[32] = { 0 };
    const uint8_t *psk = peer->cfg.has_psk ? peer->cfg.preshared_key : kZeroPsk;
    uint8_t tau[32];
    tailwg_kdf3(c, tau, k, c, psk, 32);
    wg_mix_hash(h, tau, 32);

    tailwg_aead_encrypt(resp + 44, k, nonce0, NULL, 0, h, 32);
    wg_mix_hash(h, resp + 44, 16);

    wg_mac(resp + 60, peer->mac1_key, resp, 60);
    if (peer->has_cookie && now_ms >= peer->cookie_received_ms &&
        (now_ms - peer->cookie_received_ms) < WG_COOKIE_LIFETIME_MS) {
        wg_mac(resp + 76, peer->received_cookie, resp, 76);
    }

    uint8_t t_init_send[32], t_resp_send[32];
    tailwg_kdf2(t_init_send, t_resp_send, c, NULL, 0);

    wg_keypair_t kp;
    memset(&kp, 0, sizeof(kp));
    kp.valid = 1;
    kp.is_initiator = 0;
    kp.local_index = my_idx;
    kp.remote_index = sender_idx;
    memcpy(kp.send_key, t_resp_send, 32);
    memcpy(kp.recv_key, t_init_send, 32);
    kp.send_nonce = 0;
    kp.created_ms = now_ms;

    install_keypair_responder_next(peer, &kp);
    wg_keypair_clear(&kp);
    tailwg_zeroize(t_init_send, 32);
    tailwg_zeroize(t_resp_send, 32);

    peer->last_handshake_ms = now_ms;
    peer->last_sent_any_ms = now_ms;
    if (eng->cbs.on_send_udp && peer->endpoint.valid) {
        eng->cbs.on_send_udp(eng->cbs.user_data, &peer->endpoint, resp, sizeof(resp));
    }

out_cleanup:
    tailwg_zeroize(e_priv, 32);
    tailwg_zeroize(ss, 32);
    tailwg_zeroize(k, 32);
    tailwg_zeroize(tau, 32);
    tailwg_zeroize(c, 32);
    tailwg_zeroize(h, 32);
}

static void handle_response(tailwg_engine_t *eng, const uint8_t *msg, size_t len, const tailwg_endpoint_t *src, uint64_t now_ms)
{
    if (len != WG_RESPONSE_SIZE) return;
    if (!verify_mac1(eng->my_mac1_key, msg, 60)) return;

    uint32_t sender_idx = tailwg_load_le32(msg + 4);
    uint32_t receiver_idx = tailwg_load_le32(msg + 8);
    const uint8_t *re_pub = msg + 12;

    wg_peer_t *peer = NULL;
    for (size_t i = 0; i < eng->peer_count; i++) {
        if (eng->peers[i].hs.valid_init && eng->peers[i].hs.local_index == receiver_idx) {
            peer = &eng->peers[i];
            break;
        }
    }
    if (!peer) return;

    uint8_t c[32], h[32];
    memcpy(c, peer->hs.chaining, 32);
    memcpy(h, peer->hs.hash, 32);
    tailwg_kdf1(c, c, re_pub, 32);
    wg_mix_hash(h, re_pub, 32);

    uint8_t ss[32], tau[32], k[32];
    uint8_t nonce0[12];
    tailwg_wg_nonce(nonce0, 0);

    if (tailwg_x25519(ss, peer->hs.ephemeral_priv, re_pub) != 0) goto out_cleanup;
    tailwg_kdf1(c, c, ss, 32);

    if (tailwg_x25519(ss, eng->static_priv, re_pub) != 0) goto out_cleanup;
    tailwg_kdf1(c, c, ss, 32);

    static const uint8_t kZeroPsk[32] = { 0 };
    const uint8_t *psk = peer->cfg.has_psk ? peer->cfg.preshared_key : kZeroPsk;
    tailwg_kdf3(c, tau, k, c, psk, 32);
    wg_mix_hash(h, tau, 32);

    if (tailwg_aead_decrypt(NULL, k, nonce0, msg + 44, 16, h, 32) != 0) goto out_cleanup;
    wg_mix_hash(h, msg + 44, 16);

    uint8_t t_init_send[32], t_resp_send[32];
    tailwg_kdf2(t_init_send, t_resp_send, c, NULL, 0);

    wg_keypair_t kp;
    memset(&kp, 0, sizeof(kp));
    kp.valid = 1;
    kp.is_initiator = 1;
    kp.local_index = peer->hs.local_index;
    kp.remote_index = sender_idx;
    memcpy(kp.send_key, t_init_send, 32);
    memcpy(kp.recv_key, t_resp_send, 32);
    kp.send_nonce = 0;
    kp.created_ms = now_ms;

    wg_handshake_clear(&peer->hs);
    install_keypair_initiator(peer, &kp);
    wg_keypair_clear(&kp);
    tailwg_zeroize(t_init_send, 32);
    tailwg_zeroize(t_resp_send, 32);

    if (src && src->valid) {
        peer->endpoint = *src;
    }
    peer->last_handshake_ms = now_ms;
    /* Send an empty transport keepalive to confirm session so responder promotes `next` -> `cur`. */
    send_transport_packet(eng, peer, NULL, 0, now_ms);
    flush_pending(eng, peer, now_ms);

out_cleanup:
    tailwg_zeroize(ss, 32);
    tailwg_zeroize(tau, 32);
    tailwg_zeroize(k, 32);
    tailwg_zeroize(c, 32);
    tailwg_zeroize(h, 32);
}

static void handle_cookie_reply(tailwg_engine_t *eng, const uint8_t *msg, size_t len, uint64_t now_ms)
{
    if (len != WG_COOKIE_SIZE) return;
    uint32_t receiver_idx = tailwg_load_le32(msg + 4);
    for (size_t i = 0; i < eng->peer_count; i++) {
        wg_peer_t *peer = &eng->peers[i];
        if (!peer->hs.valid_init || peer->hs.local_index != receiver_idx) continue;
        uint8_t cookie[16];
        if (tailwg_xaead_decrypt(cookie, peer->cookie_key, msg + 8, msg + 32, 32, peer->hs.last_mac1, 16) == 0) {
            memcpy(peer->received_cookie, cookie, 16);
            peer->cookie_received_ms = now_ms;
            peer->has_cookie = 1;
            tailwg_zeroize(cookie, sizeof(cookie));
        }
        break;
    }
}

static void handle_transport(tailwg_engine_t *eng, const uint8_t *msg, size_t len, const tailwg_endpoint_t *src, uint64_t now_ms)
{
    if (len < WG_TRANSPORT_HDR + WG_TAG_SIZE) return;
    size_t ct_len = len - WG_TRANSPORT_HDR;
    if (ct_len - WG_TAG_SIZE > WG_MAX_IP_PACKET) return;

    uint32_t receiver_idx = tailwg_load_le32(msg + 4);
    uint64_t counter = tailwg_load_le64(msg + 8);

    wg_peer_t *peer = NULL;
    wg_keypair_t *kp = NULL;
    int is_next = 0;
    for (size_t i = 0; i < eng->peer_count; i++) {
        wg_peer_t *p = &eng->peers[i];
        if (p->cur.valid && p->cur.local_index == receiver_idx) {
            peer = p; kp = &p->cur; break;
        }
        if (p->next.valid && p->next.local_index == receiver_idx) {
            peer = p; kp = &p->next; is_next = 1; break;
        }
        if (p->prev.valid && p->prev.local_index == receiver_idx) {
            peer = p; kp = &p->prev; break;
        }
    }
    if (!peer || !kp) return;
    if (now_ms >= kp->created_ms && (now_ms - kp->created_ms) >= WG_REJECT_AFTER_TIME_MS) return;

    /* Copy replay check before decrypt so invalid packets never advance the window. */
    uint8_t plain[WG_MAX_IP_PACKET];
    size_t plain_len = ct_len - WG_TAG_SIZE;
    uint8_t nonce[12];
    tailwg_wg_nonce(nonce, counter);
    if (tailwg_aead_decrypt(plain_len > 0 ? plain : NULL, kp->recv_key, nonce, msg + WG_TRANSPORT_HDR, ct_len, NULL, 0) != 0) {
        tailwg_zeroize(plain, plain_len);
        return;
    }
    if (!replay_check_and_update(&kp->replay, counter)) {
        tailwg_zeroize(plain, plain_len);
        return;
    }

    if (is_next) {
        promote_next_keypair(peer);
        flush_pending(eng, peer, now_ms);
    }
    if (src && src->valid) {
        peer->endpoint = *src;
    }
    peer->last_recv_data_ms = now_ms;

    if (plain_len == 0) {
        /* Empty keepalive / handshake confirmation */
        return;
    }

    if (plain_len < 20 || (plain[0] >> 4) != 4u) {
        tailwg_zeroize(plain, plain_len);
        return;
    }
    uint16_t ip_total = tailwg_load_be16(plain + 2);
    if (ip_total < 20 || ip_total > plain_len) {
        tailwg_zeroize(plain, plain_len);
        return;
    }
    uint32_t src_ip_be = 0, dst_ip_be = 0;
    memcpy(&src_ip_be, plain + 12, 4);
    memcpy(&dst_ip_be, plain + 16, 4);

    if (!peer_allows_src_ip(peer, src_ip_be)) {
        /* Cryptokey routing: drop spoofed inner source IP */
        tailwg_zeroize(plain, ip_total);
        return;
    }
    peer->rx_bytes += ip_total;

    if (eng->cfg.enable_relay_forwarding && dst_ip_be != eng->cfg.local_ip_be) {
        int dst_idx = find_peer_for_dst_ip(eng, dst_ip_be);
        if (dst_idx >= 0 && &eng->peers[dst_idx] != peer) {
            wg_peer_t *dst_peer = &eng->peers[dst_idx];
            if (dst_peer->cur.valid && dst_peer->endpoint.valid &&
                !(now_ms >= dst_peer->cur.created_ms && (now_ms - dst_peer->cur.created_ms) >= WG_REKEY_AFTER_TIME_MS)) {
                send_transport_packet(eng, dst_peer, plain, ip_total, now_ms);
            } else {
                pending_push(dst_peer, plain, ip_total);
                if (dst_peer->endpoint.valid &&
                    (dst_peer->last_rekey_attempt_ms == 0 || (now_ms - dst_peer->last_rekey_attempt_ms) >= WG_REKEY_TIMEOUT_MS)) {
                    send_handshake_initiation(eng, dst_peer, now_ms);
                }
            }
            tailwg_zeroize(plain, ip_total);
            return;
        }
    }

    if (eng->cbs.on_recv_ip) {
        int peer_idx = (int)(peer - eng->peers);
        eng->cbs.on_recv_ip(eng->cbs.user_data, peer_idx, plain, ip_total);
    }
    tailwg_zeroize(plain, ip_total);
}

/* --- Public Engine API --- */

tailwg_engine_t *tailwg_engine_create(const tailwg_config_t *cfg, const tailwg_engine_callbacks_t *cbs)
{
    if (!cfg || !cbs) return NULL;
    tailwg_engine_t *eng = (tailwg_engine_t *)calloc(1, sizeof(tailwg_engine_t));
    if (!eng) return NULL;

    eng->cfg = *cfg;
    eng->cbs = *cbs;
    memcpy(eng->static_priv, cfg->private_key, 32);
    tailwg_x25519_clamp(eng->static_priv);
    tailwg_x25519_base(eng->static_pub, eng->static_priv);

    /* Noise_IKpsk2 initial chaining key and hash */
    tailwg_blake2s(eng->initial_chain, 32, NULL, 0,
                   (const uint8_t *)kWgConstruction, strlen(kWgConstruction));
    tailwg_blake2s_ctx_t hctx;
    tailwg_blake2s_init(&hctx, 32, NULL, 0);
    tailwg_blake2s_update(&hctx, eng->initial_chain, 32);
    tailwg_blake2s_update(&hctx, (const uint8_t *)kWgIdentifier, strlen(kWgIdentifier));
    tailwg_blake2s_final(&hctx, eng->initial_hash);

    wg_derive_label_key(eng->my_mac1_key, kWgLabelMac1, eng->static_pub);
    wg_derive_label_key(eng->my_cookie_key, kWgLabelCookie, eng->static_pub);

    eng->peer_count = cfg->peer_count;
    for (size_t i = 0; i < cfg->peer_count; i++) {
        wg_peer_t *p = &eng->peers[i];
        p->cfg = cfg->peers[i];
        if (tailwg_x25519(p->precomputed_ss, eng->static_priv, p->cfg.public_key) == 0) {
            p->has_precomputed_ss = 1;
        }
        wg_derive_label_key(p->mac1_key, kWgLabelMac1, p->cfg.public_key);
        wg_derive_label_key(p->cookie_key, kWgLabelCookie, p->cfg.public_key);
        uint32_t lit_ip = 0;
        if (p->cfg.endpoint_host[0] && p->cfg.endpoint_port > 0 &&
            tailwg_parse_ipv4(p->cfg.endpoint_host, &lit_ip) == 0) {
            p->endpoint.ip_be = lit_ip;
            p->endpoint.port = p->cfg.endpoint_port;
            p->endpoint.valid = 1;
        }
    }
    return eng;
}

void tailwg_engine_destroy(tailwg_engine_t *eng)
{
    if (!eng) return;
    tailwg_zeroize(eng, sizeof(*eng));
    free(eng);
}

void tailwg_engine_set_peer_endpoint(tailwg_engine_t *eng, int peer_idx, const tailwg_endpoint_t *ep)
{
    if (!eng || peer_idx < 0 || (size_t)peer_idx >= eng->peer_count || !ep) return;
    eng->peers[peer_idx].endpoint = *ep;
}

int tailwg_engine_receive_udp(tailwg_engine_t *eng,
                              const uint8_t *pkt,
                              size_t len,
                              const tailwg_endpoint_t *src,
                              uint64_t now_ms)
{
    if (!eng || !pkt || len < 4) return -1;
    uint32_t type = tailwg_load_le32(pkt);
    switch (type) {
    case WG_MSG_INITIATION:
        handle_initiation(eng, pkt, len, src, now_ms);
        return 0;
    case WG_MSG_RESPONSE:
        handle_response(eng, pkt, len, src, now_ms);
        return 0;
    case WG_MSG_COOKIE_REPLY:
        handle_cookie_reply(eng, pkt, len, now_ms);
        return 0;
    case WG_MSG_TRANSPORT:
        handle_transport(eng, pkt, len, src, now_ms);
        return 0;
    default:
        return -1;
    }
}

int tailwg_engine_send_ip(tailwg_engine_t *eng, const uint8_t *ip_pkt, size_t len, uint64_t now_ms)
{
    if (!eng || !ip_pkt || len < 20 || len > WG_MAX_IP_PACKET || (ip_pkt[0] >> 4) != 4u) {
        return -1;
    }
    uint32_t dst_ip_be = 0;
    memcpy(&dst_ip_be, ip_pkt + 16, 4);
    int peer_idx = find_peer_for_dst_ip(eng, dst_ip_be);
    if (peer_idx < 0) {
        return -1;
    }
    wg_peer_t *peer = &eng->peers[peer_idx];
    const uint64_t rekey_after = peer->cur.is_initiator
                                     ? WG_REKEY_AFTER_TIME_MS
                                     : (WG_REKEY_AFTER_TIME_MS + 10000ULL);
    int need_rekey = (!peer->cur.valid) ||
                     (now_ms >= peer->cur.created_ms && (now_ms - peer->cur.created_ms) >= rekey_after);
    if (peer->cur.valid && peer->endpoint.valid &&
        !(now_ms >= peer->cur.created_ms && (now_ms - peer->cur.created_ms) >= WG_REJECT_AFTER_TIME_MS)) {
        send_transport_packet(eng, peer, ip_pkt, len, now_ms);
        if (need_rekey &&
            (peer->last_rekey_attempt_ms == 0 ||
             (now_ms >= peer->last_rekey_attempt_ms && (now_ms - peer->last_rekey_attempt_ms) >= WG_REKEY_TIMEOUT_MS))) {
            send_handshake_initiation(eng, peer, now_ms);
        }
        return 0;
    }
    pending_push(peer, ip_pkt, len);
    if (peer->endpoint.valid &&
        (peer->last_rekey_attempt_ms == 0 ||
         (now_ms >= peer->last_rekey_attempt_ms && (now_ms - peer->last_rekey_attempt_ms) >= WG_REKEY_TIMEOUT_MS))) {
        send_handshake_initiation(eng, peer, now_ms);
    }
    return 0;
}

void tailwg_engine_tick(tailwg_engine_t *eng, uint64_t now_ms)
{
    if (!eng) return;
    for (size_t i = 0; i < eng->peer_count; i++) {
        wg_peer_t *peer = &eng->peers[i];
        if (!peer->endpoint.valid) continue;

        /* Expire dead keypairs */
        if (peer->cur.valid && now_ms >= peer->cur.created_ms &&
            (now_ms - peer->cur.created_ms) >= WG_REJECT_AFTER_TIME_MS) {
            wg_keypair_clear(&peer->cur);
        }
        if (peer->prev.valid && now_ms >= peer->prev.created_ms &&
            (now_ms - peer->prev.created_ms) >= WG_REJECT_AFTER_TIME_MS) {
            wg_keypair_clear(&peer->prev);
        }
        if (peer->next.valid && now_ms >= peer->next.created_ms &&
            (now_ms - peer->next.created_ms) >= WG_REJECT_AFTER_TIME_MS) {
            wg_keypair_clear(&peer->next);
        }

        /* Retransmit pending handshake initiation */
        if ((peer->pending_count > 0 || peer->hs.valid_init) &&
            !peer->cur.valid &&
            (peer->last_rekey_attempt_ms == 0 || (now_ms - peer->last_rekey_attempt_ms) >= WG_REKEY_TIMEOUT_MS)) {
            send_handshake_initiation(eng, peer, now_ms);
            continue;
        }
        if (peer->hs.valid_init && now_ms >= peer->hs.sent_ms &&
            (now_ms - peer->hs.sent_ms) >= WG_REKEY_TIMEOUT_MS) {
            send_handshake_initiation(eng, peer, now_ms);
            continue;
        }

        /* Persistent keepalive */
        if (peer->cfg.persistent_keepalive_sec > 0) {
            uint64_t ka_ms = (uint64_t)peer->cfg.persistent_keepalive_sec * 1000ULL;
            if (!peer->cur.valid) {
                if (peer->last_rekey_attempt_ms == 0 || (now_ms - peer->last_rekey_attempt_ms) >= WG_REKEY_TIMEOUT_MS) {
                    send_handshake_initiation(eng, peer, now_ms);
                }
            } else if (peer->last_sent_any_ms == 0 || (now_ms - peer->last_sent_any_ms) >= ka_ms) {
                send_transport_packet(eng, peer, NULL, 0, now_ms);
            }
        }

        /* Passive keepalive after receiving data without replying */
        if (peer->cur.valid && peer->last_recv_data_ms > peer->last_sent_any_ms &&
            now_ms >= peer->last_recv_data_ms && (now_ms - peer->last_recv_data_ms) >= WG_KEEPALIVE_TIMEOUT_MS) {
            send_transport_packet(eng, peer, NULL, 0, now_ms);
        }
    }
}

int tailwg_engine_get_peer_status(const tailwg_engine_t *eng, int peer_idx, tailwg_peer_status_t *out)
{
    if (!eng || !out || peer_idx < 0 || (size_t)peer_idx >= eng->peer_count) return -1;
    const wg_peer_t *p = &eng->peers[peer_idx];
    memset(out, 0, sizeof(*out));
    out->has_session = (p->cur.valid || p->next.valid) ? 1 : 0;
    out->last_handshake_ms = p->last_handshake_ms;
    out->rx_bytes = p->rx_bytes;
    out->tx_bytes = p->tx_bytes;
    out->active_endpoint = p->endpoint;
    return 0;
}

void tailwg_engine_get_public_key(const tailwg_engine_t *eng, uint8_t pub[TAILWG_KEY_LEN])
{
    if (!eng || !pub) return;
    memcpy(pub, eng->static_pub, TAILWG_KEY_LEN);
}

int tailwg_engine_get_peer_public_key(const tailwg_engine_t *eng, int peer_idx, uint8_t pub[TAILWG_KEY_LEN])
{
    if (!eng || !pub || peer_idx < 0 || (size_t)peer_idx >= eng->peer_count) return -1;
    memcpy(pub, eng->peers[peer_idx].cfg.public_key, TAILWG_KEY_LEN);
    return 0;
}
