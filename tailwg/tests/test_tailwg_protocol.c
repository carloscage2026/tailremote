#include "tailwg.h"
#include "tailwg_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond, msg) do { if (!(cond)) { fprintf(stderr, "FAIL: %s\n", msg); return 1; } } while (0)

typedef struct fake_pkt_s {
    tailwg_endpoint_t src;
    tailwg_endpoint_t dst;
    uint8_t data[2200];
    size_t len;
} fake_pkt_t;

typedef struct fake_node_s {
    const char *name;
    tailwg_endpoint_t addr;
    tailwg_engine_t *eng;
    uint8_t last_ip[2048];
    size_t last_ip_len;
    int recv_ip_count;
} fake_node_t;

typedef struct fake_bus_s {
    fake_node_t *nodes[4];
    size_t node_count;
    fake_pkt_t queue[256];
    int head;
    int tail;
    int count;
} fake_bus_t;

static void bus_send_udp(void *ud, const tailwg_endpoint_t *dst, const uint8_t *data, size_t len)
{
    fake_node_t *sender = (fake_node_t *)ud;
    (void)sender;
    (void)dst;
    (void)data;
    (void)len;
}

typedef struct node_ctx_s {
    fake_bus_t *bus;
    fake_node_t *node;
} node_ctx_t;

static void ctx_send_udp(void *ud, const tailwg_endpoint_t *dst, const uint8_t *data, size_t len)
{
    node_ctx_t *ctx = (node_ctx_t *)ud;
    fake_bus_t *b = ctx->bus;
    if (b->count >= 256 || len > 2200) return;
    fake_pkt_t *p = &b->queue[b->tail];
    p->src = ctx->node->addr;
    p->dst = *dst;
    memcpy(p->data, data, len);
    p->len = len;
    b->tail = (b->tail + 1) % 256;
    b->count++;
}

static void ctx_recv_ip(void *ud, int peer_index, const uint8_t *ip_pkt, size_t len)
{
    (void)peer_index;
    node_ctx_t *ctx = (node_ctx_t *)ud;
    if (len <= sizeof(ctx->node->last_ip)) {
        memcpy(ctx->node->last_ip, ip_pkt, len);
        ctx->node->last_ip_len = len;
    }
    ctx->node->recv_ip_count++;
}

static void bus_pump(fake_bus_t *b, uint64_t now_ms)
{
    int guard = 0;
    while (b->count > 0 && guard++ < 512) {
        fake_pkt_t pkt = b->queue[b->head];
        b->head = (b->head + 1) % 256;
        b->count--;
        for (size_t i = 0; i < b->node_count; i++) {
            fake_node_t *n = b->nodes[i];
            if (n->addr.ip_be == pkt.dst.ip_be && n->addr.port == pkt.dst.port) {
                tailwg_engine_receive_udp(n->eng, pkt.data, pkt.len, &pkt.src, now_ms);
                break;
            }
        }
    }
}

static size_t make_ipv4(uint8_t *out, uint32_t src_be, uint32_t dst_be, const char *payload)
{
    size_t plen = strlen(payload);
    size_t total = 20 + plen;
    memset(out, 0, total);
    out[0] = 0x45;
    tailwg_store_be16(out + 2, (uint16_t)total);
    out[8] = 64;
    out[9] = 17;
    memcpy(out + 12, &src_be, 4);
    memcpy(out + 16, &dst_be, 4);
    memcpy(out + 20, payload, plen);
    return total;
}

static int test_conf_roundtrip(void)
{
    uint8_t priv[32], pub[32], peer_priv[32], peer_pub[32], psk[32];
    tailwg_generate_keypair(priv, pub);
    tailwg_generate_keypair(peer_priv, peer_pub);
    tailwg_random_bytes(psk, 32);

    tailwg_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.private_key, priv, 32);
    tailwg_parse_ipv4("10.77.0.2", &cfg.local_ip_be);
    cfg.local_prefix_len = 24;
    cfg.listen_port = 51821;
    cfg.mtu = 1380;
    cfg.enable_relay_forwarding = 1;
    cfg.peer_count = 1;
    strcpy(cfg.peers[0].name, "Office PC");
    memcpy(cfg.peers[0].public_key, peer_pub, 32);
    memcpy(cfg.peers[0].preshared_key, psk, 32);
    cfg.peers[0].has_psk = 1;
    strcpy(cfg.peers[0].endpoint_host, "203.0.113.5");
    cfg.peers[0].endpoint_port = 51820;
    tailwg_parse_cidr("10.77.0.1/32", &cfg.peers[0].allowed_ips[0]);
    cfg.peers[0].allowed_ip_count = 1;
    cfg.peers[0].persistent_keepalive_sec = 25;

    char text[2048];
    CHECK(tailwg_format_conf(&cfg, 1, text, sizeof(text)) == 0, "format_conf failed");

    tailwg_config_t parsed;
    char err[128] = { 0 };
    CHECK(tailwg_parse_conf(text, &parsed, err, sizeof(err)) == 0, err);
    CHECK(memcmp(parsed.private_key, priv, 32) == 0, "privkey mismatch");
    CHECK(parsed.local_ip_be == cfg.local_ip_be, "local ip mismatch");
    CHECK(parsed.listen_port == 51821, "listen_port mismatch");
    CHECK(parsed.peer_count == 1, "peer_count mismatch");
    CHECK(strcmp(parsed.peers[0].name, "Office PC") == 0, "peer name mismatch");
    CHECK(parsed.peers[0].has_psk == 1 && memcmp(parsed.peers[0].preshared_key, psk, 32) == 0, "psk mismatch");
    CHECK(parsed.peers[0].endpoint_port == 51820, "endpoint port mismatch");
    CHECK(parsed.peers[0].persistent_keepalive_sec == 25, "keepalive mismatch");
    return 0;
}

static int test_handshake_and_relay(void)
{
    (void)bus_send_udp;
    uint8_t a_priv[32], a_pub[32], b_priv[32], b_pub[32], h_priv[32], h_pub[32], psk[32];
    tailwg_generate_keypair(a_priv, a_pub);
    tailwg_generate_keypair(b_priv, b_pub);
    tailwg_generate_keypair(h_priv, h_pub);
    tailwg_random_bytes(psk, 32);

    uint32_t ip_a, ip_b, ip_h, ep_ip;
    tailwg_parse_ipv4("10.77.0.2", &ip_a);
    tailwg_parse_ipv4("10.77.0.3", &ip_b);
    tailwg_parse_ipv4("10.77.0.1", &ip_h);
    tailwg_parse_ipv4("127.0.0.1", &ep_ip);

    fake_bus_t bus;
    memset(&bus, 0, sizeof(bus));

    fake_node_t na = { "A", { ep_ip, 40001, 1 }, NULL, {0}, 0, 0 };
    fake_node_t nb = { "B", { ep_ip, 40002, 1 }, NULL, {0}, 0, 0 };
    fake_node_t nh = { "H", { ep_ip, 40003, 1 }, NULL, {0}, 0, 0 };
    node_ctx_t ca = { &bus, &na }, cb = { &bus, &nb }, ch = { &bus, &nh };

    /* Config A: knows only Hub (with PSK) for 10.77.0.0/24 */
    tailwg_config_t cfg_a;
    memset(&cfg_a, 0, sizeof(cfg_a));
    memcpy(cfg_a.private_key, a_priv, 32);
    cfg_a.local_ip_be = ip_a; cfg_a.local_prefix_len = 24; cfg_a.mtu = 1380;
    cfg_a.peer_count = 1;
    memcpy(cfg_a.peers[0].public_key, h_pub, 32);
    memcpy(cfg_a.peers[0].preshared_key, psk, 32);
    cfg_a.peers[0].has_psk = 1;
    strcpy(cfg_a.peers[0].endpoint_host, "127.0.0.1"); cfg_a.peers[0].endpoint_port = 40003;
    tailwg_parse_cidr("10.77.0.0/24", &cfg_a.peers[0].allowed_ips[0]);
    cfg_a.peers[0].allowed_ip_count = 1;

    /* Config B: knows only Hub (without PSK for B) for 10.77.0.0/24 */
    tailwg_config_t cfg_b;
    memset(&cfg_b, 0, sizeof(cfg_b));
    memcpy(cfg_b.private_key, b_priv, 32);
    cfg_b.local_ip_be = ip_b; cfg_b.local_prefix_len = 24; cfg_b.mtu = 1380;
    cfg_b.peer_count = 1;
    memcpy(cfg_b.peers[0].public_key, h_pub, 32);
    strcpy(cfg_b.peers[0].endpoint_host, "127.0.0.1"); cfg_b.peers[0].endpoint_port = 40003;
    tailwg_parse_cidr("10.77.0.0/24", &cfg_b.peers[0].allowed_ips[0]);
    cfg_b.peers[0].allowed_ip_count = 1;

    /* Config Hub: forwarding enabled, knows A (with PSK) and B (roaming, no initial endpoint) */
    tailwg_config_t cfg_h;
    memset(&cfg_h, 0, sizeof(cfg_h));
    memcpy(cfg_h.private_key, h_priv, 32);
    cfg_h.local_ip_be = ip_h; cfg_h.local_prefix_len = 24; cfg_h.mtu = 1380;
    cfg_h.enable_relay_forwarding = 1;
    cfg_h.peer_count = 2;
    memcpy(cfg_h.peers[0].public_key, a_pub, 32);
    memcpy(cfg_h.peers[0].preshared_key, psk, 32);
    cfg_h.peers[0].has_psk = 1;
    tailwg_parse_cidr("10.77.0.2/32", &cfg_h.peers[0].allowed_ips[0]);
    cfg_h.peers[0].allowed_ip_count = 1;
    memcpy(cfg_h.peers[1].public_key, b_pub, 32);
    tailwg_parse_cidr("10.77.0.3/32", &cfg_h.peers[1].allowed_ips[0]);
    cfg_h.peers[1].allowed_ip_count = 1;

    tailwg_engine_callbacks_t cbs_a = { &ca, ctx_send_udp, ctx_recv_ip };
    tailwg_engine_callbacks_t cbs_b = { &cb, ctx_send_udp, ctx_recv_ip };
    tailwg_engine_callbacks_t cbs_h = { &ch, ctx_send_udp, ctx_recv_ip };

    na.eng = tailwg_engine_create(&cfg_a, &cbs_a);
    nb.eng = tailwg_engine_create(&cfg_b, &cbs_b);
    nh.eng = tailwg_engine_create(&cfg_h, &cbs_h);
    bus.nodes[0] = &na; bus.nodes[1] = &nb; bus.nodes[2] = &nh; bus.node_count = 3;

    uint64_t now = 1000;
    uint8_t ip[256];
    /* Both A and B establish session with Hub */
    size_t len_b = make_ipv4(ip, ip_b, ip_h, "hello-hub-from-b");
    tailwg_engine_send_ip(nb.eng, ip, len_b, now);
    bus_pump(&bus, now + 10);
    CHECK(nh.recv_ip_count == 1, "Hub should receive packet from B");

    /* A sends packet to B -> Hub relays to B */
    size_t len_ab = make_ipv4(ip, ip_a, ip_b, "secret-mesh-a-to-b");
    tailwg_engine_send_ip(na.eng, ip, len_ab, now + 20);
    bus_pump(&bus, now + 30);
    CHECK(nb.recv_ip_count == 1, "B should receive relayed packet from A");
    CHECK(nb.last_ip_len == len_ab && memcmp(nb.last_ip + 20, "secret-mesh-a-to-b", 18) == 0,
          "relayed payload mismatch");

    /* Cryptokey routing: A tries to spoof B's source IP -> Hub must drop */
    size_t len_spoof = make_ipv4(ip, ip_b, ip_h, "spoofed");
    tailwg_engine_send_ip(na.eng, ip, len_spoof, now + 40);
    bus_pump(&bus, now + 50);
    CHECK(nh.recv_ip_count == 1, "Hub must drop spoofed source IP from A");

    /* Roaming: A changes source UDP port and sends again -> B still receives */
    na.addr.port = 49999;
    size_t len_roam = make_ipv4(ip, ip_a, ip_b, "after-roam");
    tailwg_engine_send_ip(na.eng, ip, len_roam, now + 60);
    bus_pump(&bus, now + 70);
    CHECK(nb.recv_ip_count == 2, "B should receive packet after A roamed");
    tailwg_peer_status_t st;
    CHECK(tailwg_engine_get_peer_status(nh.eng, 0, &st) == 0 && st.active_endpoint.port == 49999,
          "Hub should update A's roamed endpoint");

    /* Replay protection: re-inject a captured transport packet -> must be dropped */
    uint8_t captured[2200];
    size_t captured_len = 0;
    tailwg_endpoint_t cap_dst = {0};
    /* Capture by temporarily calling send and snooping queue before pump */
    size_t len_cap = make_ipv4(ip, ip_a, ip_b, "replay-me");
    int saved_tail = bus.tail;
    tailwg_engine_send_ip(na.eng, ip, len_cap, now + 80);
    captured_len = bus.queue[saved_tail].len;
    memcpy(captured, bus.queue[saved_tail].data, captured_len);
    cap_dst = bus.queue[saved_tail].dst;
    bus_pump(&bus, now + 90);
    CHECK(nb.recv_ip_count == 3, "B should receive original packet");
    tailwg_engine_receive_udp(nh.eng, captured, captured_len, &na.addr, now + 95);
    (void)cap_dst;
    bus_pump(&bus, now + 100);
    CHECK(nb.recv_ip_count == 3, "Replayed transport packet must be dropped");

    tailwg_engine_destroy(na.eng);
    tailwg_engine_destroy(nb.eng);
    tailwg_engine_destroy(nh.eng);
    return 0;
}

static int test_simultaneous_initiation(void)
{
    uint8_t a_priv[32], a_pub[32], b_priv[32], b_pub[32];
    tailwg_generate_keypair(a_priv, a_pub);
    tailwg_generate_keypair(b_priv, b_pub);

    uint32_t ip_a, ip_b, ep_ip;
    tailwg_parse_ipv4("10.77.0.1", &ip_a);
    tailwg_parse_ipv4("10.77.0.2", &ip_b);
    tailwg_parse_ipv4("127.0.0.1", &ep_ip);

    fake_bus_t bus;
    memset(&bus, 0, sizeof(bus));

    fake_node_t na = { "A", { ep_ip, 41001, 1 }, NULL, {0}, 0, 0 };
    fake_node_t nb = { "B", { ep_ip, 41002, 1 }, NULL, {0}, 0, 0 };
    node_ctx_t ca = { &bus, &na }, cb = { &bus, &nb };

    tailwg_config_t cfg_a, cfg_b;
    memset(&cfg_a, 0, sizeof(cfg_a));
    memset(&cfg_b, 0, sizeof(cfg_b));
    memcpy(cfg_a.private_key, a_priv, 32);
    cfg_a.local_ip_be = ip_a; cfg_a.local_prefix_len = 24; cfg_a.mtu = 1380;
    cfg_a.peer_count = 1;
    memcpy(cfg_a.peers[0].public_key, b_pub, 32);
    strcpy(cfg_a.peers[0].endpoint_host, "127.0.0.1"); cfg_a.peers[0].endpoint_port = 41002;
    tailwg_parse_cidr("10.77.0.2/32", &cfg_a.peers[0].allowed_ips[0]);
    cfg_a.peers[0].allowed_ip_count = 1;

    memcpy(cfg_b.private_key, b_priv, 32);
    cfg_b.local_ip_be = ip_b; cfg_b.local_prefix_len = 24; cfg_b.mtu = 1380;
    cfg_b.peer_count = 1;
    memcpy(cfg_b.peers[0].public_key, a_pub, 32);
    strcpy(cfg_b.peers[0].endpoint_host, "127.0.0.1"); cfg_b.peers[0].endpoint_port = 41001;
    tailwg_parse_cidr("10.77.0.1/32", &cfg_b.peers[0].allowed_ips[0]);
    cfg_b.peers[0].allowed_ip_count = 1;

    tailwg_engine_callbacks_t cbs_a = { &ca, ctx_send_udp, ctx_recv_ip };
    tailwg_engine_callbacks_t cbs_b = { &cb, ctx_send_udp, ctx_recv_ip };
    na.eng = tailwg_engine_create(&cfg_a, &cbs_a);
    nb.eng = tailwg_engine_create(&cfg_b, &cbs_b);
    bus.nodes[0] = &na; bus.nodes[1] = &nb; bus.node_count = 2;

    uint8_t ip[256];
    uint64_t now = 2000;
    /* Both nodes emit Type 1 Initiations BEFORE either packet is delivered. */
    size_t len_ab = make_ipv4(ip, ip_a, ip_b, "dual-a-to-b");
    size_t len_ba = make_ipv4(ip, ip_b, ip_a, "dual-b-to-a");
    tailwg_engine_send_ip(na.eng, ip, make_ipv4(ip, ip_a, ip_b, "dual-a-to-b"), now);
    tailwg_engine_send_ip(nb.eng, ip, make_ipv4(ip, ip_b, ip_a, "dual-b-to-a"), now);
    bus_pump(&bus, now + 5);

    CHECK(nb.recv_ip_count == 1 && nb.last_ip_len == len_ab &&
          memcmp(nb.last_ip + 20, "dual-a-to-b", 11) == 0,
          "B must receive A's packet after simultaneous initiation");
    CHECK(na.recv_ip_count == 1 && na.last_ip_len == len_ba &&
          memcmp(na.last_ip + 20, "dual-b-to-a", 11) == 0,
          "A must receive B's packet after simultaneous initiation");

    tailwg_engine_destroy(na.eng);
    tailwg_engine_destroy(nb.eng);
    return 0;
}

static int test_responder_rekey(void)
{
    uint8_t a_priv[32], a_pub[32], b_priv[32], b_pub[32];
    tailwg_generate_keypair(a_priv, a_pub);
    tailwg_generate_keypair(b_priv, b_pub);

    uint32_t ip_a, ip_b, ep_ip;
    tailwg_parse_ipv4("10.77.0.1", &ip_a);
    tailwg_parse_ipv4("10.77.0.2", &ip_b);
    tailwg_parse_ipv4("127.0.0.1", &ep_ip);

    fake_bus_t bus;
    memset(&bus, 0, sizeof(bus));

    fake_node_t na = { "A", { ep_ip, 42001, 1 }, NULL, {0}, 0, 0 };
    fake_node_t nb = { "B", { ep_ip, 42002, 1 }, NULL, {0}, 0, 0 };
    node_ctx_t ca = { &bus, &na }, cb = { &bus, &nb };

    tailwg_config_t cfg_a, cfg_b;
    memset(&cfg_a, 0, sizeof(cfg_a));
    memset(&cfg_b, 0, sizeof(cfg_b));
    memcpy(cfg_a.private_key, a_priv, 32);
    cfg_a.local_ip_be = ip_a; cfg_a.local_prefix_len = 24; cfg_a.mtu = 1380;
    cfg_a.peer_count = 1;
    memcpy(cfg_a.peers[0].public_key, b_pub, 32);
    strcpy(cfg_a.peers[0].endpoint_host, "127.0.0.1"); cfg_a.peers[0].endpoint_port = 42002;
    tailwg_parse_cidr("10.77.0.2/32", &cfg_a.peers[0].allowed_ips[0]);
    cfg_a.peers[0].allowed_ip_count = 1;

    memcpy(cfg_b.private_key, b_priv, 32);
    cfg_b.local_ip_be = ip_b; cfg_b.local_prefix_len = 24; cfg_b.mtu = 1380;
    cfg_b.peer_count = 1;
    memcpy(cfg_b.peers[0].public_key, a_pub, 32);
    strcpy(cfg_b.peers[0].endpoint_host, "127.0.0.1"); cfg_b.peers[0].endpoint_port = 42001;
    tailwg_parse_cidr("10.77.0.1/32", &cfg_b.peers[0].allowed_ips[0]);
    cfg_b.peers[0].allowed_ip_count = 1;

    tailwg_engine_callbacks_t cbs_a = { &ca, ctx_send_udp, ctx_recv_ip };
    tailwg_engine_callbacks_t cbs_b = { &cb, ctx_send_udp, ctx_recv_ip };
    na.eng = tailwg_engine_create(&cfg_a, &cbs_a);
    nb.eng = tailwg_engine_create(&cfg_b, &cbs_b);
    bus.nodes[0] = &na; bus.nodes[1] = &nb; bus.node_count = 2;

    uint8_t ip[256];
    uint64_t now = 5000;
    /* A initiates handshake; B is responder. */
    tailwg_engine_send_ip(na.eng, ip, make_ipv4(ip, ip_a, ip_b, "init"), now);
    bus_pump(&bus, now + 10);
    CHECK(nb.recv_ip_count == 1, "initial A->B delivery failed");

    /* Advance past responder rekey threshold (130s) while keeping A silent. */
    now += 135000;
    tailwg_engine_send_ip(nb.eng, ip, make_ipv4(ip, ip_b, ip_a, "rekey-trigger"), now);
    bus_pump(&bus, now + 20);
    CHECK(na.recv_ip_count == 1, "responder B->A delivery at 135s failed");

    /* Advance past original 180s reject threshold; new keypair must still deliver B->A. */
    now += 60000;
    size_t post_len = make_ipv4(ip, ip_b, ip_a, "after-195s");
    tailwg_engine_send_ip(nb.eng, ip, post_len, now);
    bus_pump(&bus, now + 20);
    CHECK(na.recv_ip_count == 2 && na.last_ip_len == post_len &&
          memcmp(na.last_ip + 20, "after-195s", 10) == 0,
          "responder B->A must stay alive past 180s after self-rekey");

    tailwg_engine_destroy(na.eng);
    tailwg_engine_destroy(nb.eng);
    return 0;
}

int main(void)
{
    if (test_conf_roundtrip() != 0) return 1;
    if (test_handshake_and_relay() != 0) return 1;
    if (test_simultaneous_initiation() != 0) return 1;
    if (test_responder_rekey() != 0) return 1;
    printf("test_tailwg_protocol: ALL PASSED\n");
    return 0;
}
