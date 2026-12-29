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

static void a_send_ip(void *ud, const uint8_t *pkt, size_t len, uint64_t now_ms)
{
    (void)now_ms;
    sim_enqueue((tcp_sim_t *)ud, 1, pkt, len);
}
static void b_send_ip(void *ud, const uint8_t *pkt, size_t len, uint64_t now_ms)
{
    (void)now_ms;
    sim_enqueue((tcp_sim_t *)ud, 0, pkt, len);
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
    ((tcp_sim_t *)ud)->server_conn = conn_id;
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

    free(src);
    free(sim.rx_buf);
    tailwg_net_destroy(sim.a);
    tailwg_net_destroy(sim.b);
    free(sim_ptr);
    printf("test_tailwg_tcp: ALL PASSED (2 MiB under 5%% loss)\n");
    return 0;
#undef sim
}
