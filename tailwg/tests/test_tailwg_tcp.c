#include "tailwg.h"
#include "tailwg_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond, msg) do { if (!(cond)) { fprintf(stderr, "FAIL: %s\n", msg); return 1; } } while (0)

typedef struct ip_pkt_s {
    uint32_t dst_net; /* 0 = A, 1 = B */
    uint8_t data[2048];
    size_t len;
} ip_pkt_t;

typedef struct tcp_sim_s {
    tailwg_net_t *a;
    tailwg_net_t *b;
    uint32_t ip_a;
    uint32_t ip_b;
    ip_pkt_t q[1024];
    int head, tail, count;
    int drop_every;
    int tx_seq;
    int server_conn;
    int abort_on_accept;
    int aborted_count;
    int zero_ip_emitted;
    int inject_payload_on_third_ack;
    uint8_t *rx_buf;
    size_t rx_len;
    size_t rx_cap;
    int udp_recv_count;
    char last_udp[64];
} tcp_sim_t;

static void sim_enqueue(tcp_sim_t *s, uint32_t target, const uint8_t *pkt, size_t len)
{
    s->tx_seq++;
    if (s->drop_every > 0 && (s->tx_seq % s->drop_every) == 0) {
        return; /* simulated packet drop */
    }
    if (s->count >= 1024 || len > 2048) return;
    ip_pkt_t *slot = &s->q[s->tail];
    slot->dst_net = target;
    memcpy(slot->data, pkt, len);
    slot->len = len;
    s->tail = (s->tail + 1) % 1024;
    s->count++;
}

static uint16_t test_csum_acc(uint32_t sum, const uint8_t *data, size_t len)
{
    while (len > 1) { sum += ((uint32_t)data[0] << 8) | data[1]; data += 2; len -= 2; }
    if (len == 1) sum += (uint32_t)data[0] << 8;
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint16_t)(~sum & 0xFFFFu);
}

static void a_send_ip(void *ud, const uint8_t *pkt, size_t len, uint64_t now_ms)
{
    (void)now_ms;
    tcp_sim_t *s = (tcp_sim_t *)ud;
    if (s->inject_payload_on_third_ack && len == 40 && pkt[9] == 6 && pkt[33] == 0x10) {
        /* Mutate the 3rd handshake ACK to also carry "hi" payload + FIN. */
        uint8_t mod[42];
        memcpy(mod, pkt, 40);
        mod[2] = 0; mod[3] = 42;
        mod[10] = mod[11] = 0;
        uint16_t ipcs = test_csum_acc(0, mod, 20);
        mod[10] = (uint8_t)(ipcs >> 8); mod[11] = (uint8_t)ipcs;
        mod[33] = 0x11; /* FIN|ACK */
        mod[40] = 'h'; mod[41] = 'i';
        mod[36] = mod[37] = 0;
        uint32_t psum = 0;
        psum += ((uint32_t)mod[12] << 8) | mod[13];
        psum += ((uint32_t)mod[14] << 8) | mod[15];
        psum += ((uint32_t)mod[16] << 8) | mod[17];
        psum += ((uint32_t)mod[18] << 8) | mod[19];
        psum += 6u + 22u;
        uint16_t tcpcs = test_csum_acc(psum, mod + 20, 22);
        mod[36] = (uint8_t)(tcpcs >> 8); mod[37] = (uint8_t)tcpcs;
        s->inject_payload_on_third_ack = 0;
        sim_enqueue(s, 1, mod, sizeof(mod));
        return;
    }
    sim_enqueue(s, 1, pkt, len);
}
static void b_send_ip(void *ud, const uint8_t *pkt, size_t len, uint64_t now_ms)
{
    (void)now_ms;
    tcp_sim_t *s = (tcp_sim_t *)ud;
    if (len >= 20 && pkt[16] == 0 && pkt[17] == 0 && pkt[18] == 0 && pkt[19] == 0) {
        s->zero_ip_emitted++;
    }
    sim_enqueue(s, 0, pkt, len);
}
static void b_udp_recv(void *ud, uint32_t src_ip, uint16_t src_port, uint16_t dst_port, const uint8_t *data, size_t len)
{
    (void)src_ip; (void)src_port; (void)dst_port;
    tcp_sim_t *s = (tcp_sim_t *)ud;
    s->udp_recv_count++;
    if (len < sizeof(s->last_udp)) {
        memcpy(s->last_udp, data, len);
        s->last_udp[len] = '\0';
    }
}
static void b_tcp_accept(void *ud, int conn_id, uint32_t remote_ip, uint16_t remote_port, uint16_t local_port)
{
    (void)remote_ip; (void)remote_port; (void)local_port;
    tcp_sim_t *s = (tcp_sim_t *)ud;
    if (s->abort_on_accept) {
        s->abort_on_accept = 0;
        s->aborted_count++;
        tailwg_net_tcp_abort(s->b, conn_id, 9000);
        return;
    }
    s->server_conn = conn_id;
}
static void noop_evt(void *ud, int conn_id, uint32_t evts)
{
    (void)ud; (void)conn_id; (void)evts;
}

static void sim_pump(tcp_sim_t *s, uint64_t now_ms)
{
    int guard = 0;
    while (s->count > 0 && guard++ < 4096) {
        ip_pkt_t p = s->q[s->head];
        s->head = (s->head + 1) % 1024;
        s->count--;
        if (p.dst_net == 0) {
            tailwg_net_input_ip(s->a, p.data, p.len, now_ms);
        } else {
            tailwg_net_input_ip(s->b, p.data, p.len, now_ms);
        }
    }
}

int main(void)
{
    tcp_sim_t *sim_ptr = (tcp_sim_t *)calloc(1, sizeof(tcp_sim_t));
    CHECK(sim_ptr != NULL, "oom sim");
#define sim (*sim_ptr)
    sim.server_conn = -1;
    tailwg_parse_ipv4("10.77.0.1", &sim.ip_a);
    tailwg_parse_ipv4("10.77.0.2", &sim.ip_b);

    tailwg_net_callbacks_t cbs_a = { &sim, a_send_ip, NULL, NULL, noop_evt };
    tailwg_net_callbacks_t cbs_b = { &sim, b_send_ip, b_udp_recv, b_tcp_accept, noop_evt };
    sim.a = tailwg_net_create(sim.ip_a, 1380, &cbs_a);
    sim.b = tailwg_net_create(sim.ip_b, 1380, &cbs_b);

    uint64_t now = 1000;

    /* 1. UDP test */
    tailwg_net_send_udp(sim.a, 12345, sim.ip_b, 54321, (const uint8_t *)"ping-udp", 8, now);
    sim_pump(&sim, now);
    CHECK(sim.udp_recv_count == 1 && strcmp(sim.last_udp, "ping-udp") == 0, "UDP delivery mismatch");

    /* 2. TCP 2 MiB transfer with ~5% packet loss */
    const size_t total = 2u * 1024u * 1024u;
    uint8_t *src = (uint8_t *)malloc(total);
    sim.rx_buf = (uint8_t *)malloc(total);
    sim.rx_cap = total;
    CHECK(src && sim.rx_buf, "oom");
    for (size_t i = 0; i < total; i++) {
        src[i] = (uint8_t)((i * 131u + 17u) & 0xFFu);
    }

    sim.drop_every = 20; /* 5% drop */
    CHECK(tailwg_net_tcp_listen(sim.b, 7444) == 0, "listen failed");
    int cli = tailwg_net_tcp_connect(sim.a, sim.ip_b, 7444, now);
    CHECK(cli >= 0, "connect failed");

    size_t sent = 0;
    int closed_sent = 0;
    uint8_t tmp[16384];
    for (int step = 0; step < 50000 && sim.rx_len < total; step++) {
        now += 10;
        sim_pump(&sim, now);
        if (sent < total && tailwg_net_tcp_is_writable(sim.a, cli)) {
            size_t chunk = total - sent;
            if (chunk > 8192) chunk = 8192;
            int n = tailwg_net_tcp_send(sim.a, cli, src + sent, chunk, now);
            if (n > 0) sent += (size_t)n;
        }
        if (sent == total && !closed_sent) {
            tailwg_net_tcp_close(sim.a, cli, now);
            closed_sent = 1;
        }
        if (sim.server_conn >= 0) {
            for (;;) {
                int r = tailwg_net_tcp_recv(sim.b, sim.server_conn, tmp, sizeof(tmp), now);
                if (r > 0) {
                    CHECK(sim.rx_len + (size_t)r <= total, "rx overflow");
                    memcpy(sim.rx_buf + sim.rx_len, tmp, (size_t)r);
                    sim.rx_len += (size_t)r;
                } else {
                    break;
                }
            }
        }
        tailwg_net_tick(sim.a, now);
        tailwg_net_tick(sim.b, now);
        sim_pump(&sim, now);
    }

    CHECK(sim.rx_len == total, "did not receive full 2 MiB stream under 5% loss");
    CHECK(memcmp(src, sim.rx_buf, total) == 0, "2 MiB stream byte mismatch");

    /* 3. Regression: on_tcp_accept calling tailwg_net_tcp_abort on a piggybacked FIN+ACK+payload
          must return immediately and never fall through onto the freed TCP_ST_FREE slot. */
    sim.drop_every = 0;
    sim.abort_on_accept = 1;
    sim.inject_payload_on_third_ack = 1;
    sim.zero_ip_emitted = 0;
    sim.server_conn = -1;
    int doomed = tailwg_net_tcp_connect(sim.a, sim.ip_b, 7444, now + 100);
    CHECK(doomed >= 0, "regression connect failed");
    for (int i = 0; i < 10; i++) {
        now += 20;
        sim_pump(&sim, now);
    }
    CHECK(sim.aborted_count == 1, "expected abort on accept");
    CHECK(sim.zero_ip_emitted == 0, "freed TCP_ST_FREE slot must not emit packets to 0.0.0.0");

    /* Verify subsequent connection reuses the slot cleanly. */
    int healthy = tailwg_net_tcp_connect(sim.a, sim.ip_b, 7444, now + 100);
    CHECK(healthy >= 0, "slot reuse connect failed");
    for (int i = 0; i < 10 && sim.server_conn < 0; i++) {
        now += 20;
        sim_pump(&sim, now);
    }
    CHECK(sim.server_conn >= 0, "slot reuse accept failed");
    const uint8_t msg[] = "after-abort";
    CHECK(tailwg_net_tcp_send(sim.a, healthy, msg, sizeof(msg) - 1, now) == (int)(sizeof(msg) - 1), "reuse send failed");
    for (int i = 0; i < 10; i++) {
        now += 20;
        sim_pump(&sim, now);
    }
    uint8_t check_buf[32];
    int got = tailwg_net_tcp_recv(sim.b, sim.server_conn, check_buf, sizeof(check_buf), now);
    CHECK(got == (int)(sizeof(msg) - 1) && memcmp(check_buf, msg, sizeof(msg) - 1) == 0, "reuse payload mismatch");

    free(src);
    free(sim.rx_buf);
    tailwg_net_destroy(sim.a);
    tailwg_net_destroy(sim.b);
    free(sim_ptr);
    printf("test_tailwg_tcp: ALL PASSED (2 MiB under 5%% loss)\n");
    return 0;
#undef sim
}
