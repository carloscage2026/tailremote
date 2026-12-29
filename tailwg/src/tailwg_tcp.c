#include "tailwg.h"
#include "tailwg_platform.h"

#include <stdlib.h>
#include <string.h>

#define WG_NET_MAX_LISTENERS  8
#define WG_NET_MAX_CONNS      128
#define WG_TCP_BUF_SIZE       (256u * 1024u)
#define WG_TCP_BUF_MASK       (WG_TCP_BUF_SIZE - 1u)
#define WG_TCP_OOO_SLOTS      32
#define WG_TCP_MAX_SEG_DATA   1280u
#define WG_TCP_RTO_INIT_MS    300ULL
#define WG_TCP_RTO_MIN_MS     150ULL
#define WG_TCP_RTO_MAX_MS     10000ULL
#define WG_TCP_TIME_WAIT_MS   2000ULL
#define WG_TCP_IDLE_TIMEOUT   120000ULL
#define WG_TCP_PERSIST_MS     500ULL
#define WG_TCP_WIN_SCALE      2u /* 256 KiB / 4 = 65535 max 16-bit window */

#define TCP_FIN 0x01u
#define TCP_SYN 0x02u
#define TCP_RST 0x04u
#define TCP_PSH 0x08u
#define TCP_ACK 0x10u

enum {
    TCP_ST_FREE = 0,
    TCP_ST_SYN_SENT,
    TCP_ST_SYN_RCVD,
    TCP_ST_ESTABLISHED,
    TCP_ST_FIN_WAIT_1,
    TCP_ST_FIN_WAIT_2,
    TCP_ST_CLOSE_WAIT,
    TCP_ST_CLOSING,
    TCP_ST_LAST_ACK,
    TCP_ST_TIME_WAIT
};

typedef struct tcp_ooo_seg_s {
    int used;
    uint32_t seq;
    uint16_t len;
    uint8_t data[WG_TCP_MAX_SEG_DATA];
} tcp_ooo_seg_t;

typedef struct tcp_conn_s {
    int state;
    uint32_t local_ip_be;
    uint32_t remote_ip_be;
    uint16_t local_port;
    uint16_t remote_port;

    uint32_t snd_una;
    uint32_t snd_nxt;
    uint32_t snd_wnd;
    uint8_t  snd_wscale;
    uint8_t  rcv_wscale;
    int      wscale_ok;
    uint16_t peer_mss;
    uint16_t eff_mss;

    uint32_t rcv_nxt;
    uint32_t rcv_fin_seq;
    int      got_fin;
    int      app_closed;
    int      fin_sent;
    uint32_t fin_seq;
    int      notified_connected;
    int      notified_closed;

    uint8_t  tx_buf[WG_TCP_BUF_SIZE];
    uint32_t tx_head; /* byte offset corresponding to snd_una */
    uint32_t tx_len;  /* total unsent + in-flight bytes */

    uint8_t  rx_buf[WG_TCP_BUF_SIZE];
    uint32_t rx_head;
    uint32_t rx_len;

    tcp_ooo_seg_t ooo[WG_TCP_OOO_SLOTS];

    /* RTT / RTO (Jacobson/Karels in ms) */
    uint32_t srtt_ms;
    uint32_t rttvar_ms;
    uint64_t rto_ms;
    int      rtt_valid;
    uint32_t rtt_seq;
    uint64_t rtt_sent_ms;
    int      rtt_measuring;

    uint64_t rto_deadline_ms;
    uint64_t time_wait_deadline_ms;
    uint64_t last_activity_ms;
    uint64_t last_persist_ms;
    int      rto_retries;
    int      dup_acks;
    uint32_t last_ack;
    uint32_t cwnd;
    uint32_t ssthresh;
} tcp_conn_t;

struct tailwg_net_s {
    uint32_t local_ip_be;
    uint16_t mtu;
    uint16_t ip_id;
    uint16_t next_ephemeral;
    tailwg_net_callbacks_t cbs;
    uint16_t listeners[WG_NET_MAX_LISTENERS];
    size_t listener_count;
    tcp_conn_t conns[WG_NET_MAX_CONNS];
};

static inline int seq_lt(uint32_t a, uint32_t b) { return (int32_t)(a - b) < 0; }
static inline int seq_le(uint32_t a, uint32_t b) { return (int32_t)(a - b) <= 0; }
static inline int seq_gt(uint32_t a, uint32_t b) { return (int32_t)(a - b) > 0; }
static inline int seq_ge(uint32_t a, uint32_t b) { return (int32_t)(a - b) >= 0; }

static uint16_t inet_csum_acc(uint32_t sum, const uint8_t *data, size_t len)
{
    while (len > 1) {
        sum += ((uint32_t)data[0] << 8) | (uint32_t)data[1];
        data += 2;
        len -= 2;
    }
    if (len == 1) {
        sum += (uint32_t)data[0] << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFu);
}

static uint16_t l4_csum(uint32_t src_be, uint32_t dst_be, uint8_t proto, const uint8_t *l4, size_t l4_len)
{
    uint32_t s = ntohl(src_be);
    uint32_t d = ntohl(dst_be);
    uint32_t sum = 0;
    sum += (s >> 16) & 0xFFFFu;
    sum += s & 0xFFFFu;
    sum += (d >> 16) & 0xFFFFu;
    sum += d & 0xFFFFu;
    sum += (uint32_t)proto;
    sum += (uint32_t)l4_len;
    return inet_csum_acc(sum, l4, l4_len);
}

static void emit_ip(tailwg_net_t *net, uint32_t dst_ip_be, uint8_t proto, const uint8_t *payload, size_t payload_len, uint64_t now_ms)
{
    if (!net->cbs.on_send_ip || payload_len > 1900u) return;
    uint8_t pkt[2000];
    size_t total = 20u + payload_len;
    pkt[0] = 0x45u;
    pkt[1] = 0x00u;
    tailwg_store_be16(pkt + 2, (uint16_t)total);
    tailwg_store_be16(pkt + 4, ++net->ip_id);
    tailwg_store_be16(pkt + 6, 0x4000u); /* DF */
    pkt[8] = 64u;
    pkt[9] = proto;
    pkt[10] = pkt[11] = 0;
    memcpy(pkt + 12, &net->local_ip_be, 4);
    memcpy(pkt + 16, &dst_ip_be, 4);
    tailwg_store_be16(pkt + 10, inet_csum_acc(0, pkt, 20));
    if (payload_len > 0) memcpy(pkt + 20, payload, payload_len);
    net->cbs.on_send_ip(net->cbs.user_data, pkt, total, now_ms);
}

static void tcp_emit_raw(tailwg_net_t *net, uint32_t dst_ip_be, uint16_t src_port, uint16_t dst_port,
                         uint32_t seq, uint32_t ack, uint8_t flags, uint16_t win,
                         const uint8_t *opts, size_t opt_len,
                         const uint8_t *data, size_t data_len, uint64_t now_ms)
{
    uint8_t seg[1600];
    size_t hdr_len = 20u + opt_len;
    if (hdr_len + data_len > sizeof(seg) || (opt_len & 3u) != 0) return;

    tailwg_store_be16(seg + 0, src_port);
    tailwg_store_be16(seg + 2, dst_port);
    tailwg_store_be32(seg + 4, seq);
    tailwg_store_be32(seg + 8, ack);
    seg[12] = (uint8_t)((hdr_len / 4u) << 4);
    seg[13] = flags;
    tailwg_store_be16(seg + 14, win);
    seg[16] = seg[17] = 0;
    seg[18] = seg[19] = 0;
    if (opt_len > 0) memcpy(seg + 20, opts, opt_len);
    if (data_len > 0) memcpy(seg + hdr_len, data, data_len);

    uint16_t csum = l4_csum(net->local_ip_be, dst_ip_be, 6u, seg, hdr_len + data_len);
    tailwg_store_be16(seg + 16, csum);
    emit_ip(net, dst_ip_be, 6u, seg, hdr_len + data_len, now_ms);
}

static uint16_t tcp_adv_window(const tcp_conn_t *c)
{
    uint32_t free_space = WG_TCP_BUF_SIZE - c->rx_len;
    uint32_t scaled = free_space >> (c->wscale_ok ? c->rcv_wscale : 0);
    if (scaled > 65535u) scaled = 65535u;
    return (uint16_t)scaled;
}

static void tcp_emit_conn(tailwg_net_t *net, tcp_conn_t *c, uint32_t seq, uint8_t flags,
                          const uint8_t *data, size_t data_len, uint64_t now_ms)
{
    uint8_t opts[8];
    size_t opt_len = 0;
    uint16_t win = tcp_adv_window(c);
    if (flags & TCP_SYN) {
        uint16_t my_mss = (net->mtu > 40u) ? (uint16_t)(net->mtu - 40u) : 1200u;
        if (my_mss > WG_TCP_MAX_SEG_DATA) my_mss = WG_TCP_MAX_SEG_DATA;
        opts[0] = 2u; opts[1] = 4u;
        tailwg_store_be16(opts + 2, my_mss);
        opts[4] = 1u; /* NOP */
        opts[5] = 3u; opts[6] = 3u; opts[7] = (uint8_t)WG_TCP_WIN_SCALE;
        opt_len = 8;
        /* Per RFC 7323, SYN/SYN-ACK window field is unscaled. */
        uint32_t raw_free = WG_TCP_BUF_SIZE - c->rx_len;
        win = (uint16_t)(raw_free > 65535u ? 65535u : raw_free);
    }
    tcp_emit_raw(net, c->remote_ip_be, c->local_port, c->remote_port,
                 seq, c->rcv_nxt, flags, win, opts, opt_len, data, data_len, now_ms);
    c->last_activity_ms = now_ms;
}

static uint32_t tcp_tx_read(const tcp_conn_t *c, uint32_t offset, uint8_t *out, uint32_t len)
{
    uint32_t pos = (c->tx_head + offset) & WG_TCP_BUF_MASK;
    uint32_t first = WG_TCP_BUF_SIZE - pos;
    if (first >= len) {
        memcpy(out, c->tx_buf + pos, len);
    } else {
        memcpy(out, c->tx_buf + pos, first);
        memcpy(out + first, c->tx_buf, len - first);
    }
    return len;
}

static uint32_t tcp_rx_write(tcp_conn_t *c, const uint8_t *data, uint32_t len)
{
    uint32_t free_space = WG_TCP_BUF_SIZE - c->rx_len;
    if (len > free_space) len = free_space;
    if (len == 0) return 0;
    uint32_t tail = (c->rx_head + c->rx_len) & WG_TCP_BUF_MASK;
    uint32_t first = WG_TCP_BUF_SIZE - tail;
    if (first >= len) {
        memcpy(c->rx_buf + tail, data, len);
    } else {
        memcpy(c->rx_buf + tail, data, first);
        memcpy(c->rx_buf, data + first, len - first);
    }
    c->rx_len += len;
    return len;
}

static void tcp_clear_conn(tcp_conn_t *c)
{
    memset(c, 0, sizeof(*c));
}

static int tcp_conn_id(const tailwg_net_t *net, const tcp_conn_t *c)
{
    return (int)(c - net->conns);
}

static void tcp_notify(tailwg_net_t *net, tcp_conn_t *c, uint32_t events)
{
    if (net->cbs.on_tcp_event && events != 0) {
        net->cbs.on_tcp_event(net->cbs.user_data, tcp_conn_id(net, c), events);
    }
}

static void tcp_arm_rto(tcp_conn_t *c, uint64_t now_ms)
{
    c->rto_deadline_ms = now_ms + c->rto_ms;
}

static void tcp_update_rtt(tcp_conn_t *c, uint64_t sample_ms)
{
    if (sample_ms == 0) sample_ms = 1;
    if (!c->rtt_valid) {
        c->srtt_ms = (uint32_t)sample_ms;
        c->rttvar_ms = (uint32_t)(sample_ms / 2u);
        c->rtt_valid = 1;
    } else {
        int32_t err = (int32_t)sample_ms - (int32_t)c->srtt_ms;
        int32_t abs_err = err < 0 ? -err : err;
        c->rttvar_ms = (3u * c->rttvar_ms + (uint32_t)abs_err) / 4u;
        c->srtt_ms = (7u * c->srtt_ms + (uint32_t)sample_ms) / 8u;
    }
    uint64_t rto = (uint64_t)c->srtt_ms + (uint64_t)(4u * c->rttvar_ms);
    if (rto < WG_TCP_RTO_MIN_MS) rto = WG_TCP_RTO_MIN_MS;
    if (rto > WG_TCP_RTO_MAX_MS) rto = WG_TCP_RTO_MAX_MS;
    c->rto_ms = rto;
}

static uint32_t tcp_flight_bytes(const tcp_conn_t *c)
{
    return c->snd_nxt - c->snd_una;
}

static void tcp_flush_tx(tailwg_net_t *net, tcp_conn_t *c, uint64_t now_ms)
{
    if (c->state != TCP_ST_ESTABLISHED && c->state != TCP_ST_CLOSE_WAIT &&
        c->state != TCP_ST_FIN_WAIT_1) {
        return;
    }
    uint32_t inflight = tcp_flight_bytes(c);
    uint32_t data_inflight = inflight;
    if (c->fin_sent && seq_gt(c->snd_nxt, c->fin_seq)) {
        data_inflight = inflight - 1u;
    }
    uint32_t effective_wnd = c->snd_wnd;
    if (c->cwnd < effective_wnd) effective_wnd = c->cwnd;

    while (data_inflight < c->tx_len && data_inflight < effective_wnd) {
        uint32_t avail_data = c->tx_len - data_inflight;
        uint32_t avail_wnd = effective_wnd - data_inflight;
        uint32_t seg_len = avail_data < avail_wnd ? avail_data : avail_wnd;
        if (seg_len > c->eff_mss) seg_len = c->eff_mss;
        uint8_t buf[WG_TCP_MAX_SEG_DATA];
        tcp_tx_read(c, data_inflight, buf, seg_len);
        uint8_t flags = TCP_ACK;
        if (data_inflight + seg_len == c->tx_len) flags |= TCP_PSH;
        if (!c->rtt_measuring) {
            c->rtt_measuring = 1;
            c->rtt_seq = c->snd_nxt + seg_len;
            c->rtt_sent_ms = now_ms;
        }
        tcp_emit_conn(net, c, c->snd_nxt, flags, buf, seg_len, now_ms);
        c->snd_nxt += seg_len;
        data_inflight += seg_len;
        if (c->rto_deadline_ms == 0) tcp_arm_rto(c, now_ms);
    }

    /* Send FIN once all buffered payload bytes have been transmitted. */
    if (c->app_closed && !c->fin_sent && data_inflight == c->tx_len &&
        (c->state == TCP_ST_FIN_WAIT_1 || c->state == TCP_ST_LAST_ACK)) {
        c->fin_sent = 1;
        c->fin_seq = c->snd_nxt;
        tcp_emit_conn(net, c, c->snd_nxt, TCP_FIN | TCP_ACK, NULL, 0, now_ms);
        c->snd_nxt += 1u;
        if (c->rto_deadline_ms == 0) tcp_arm_rto(c, now_ms);
    }
}

static void tcp_retransmit_first(tailwg_net_t *net, tcp_conn_t *c, uint64_t now_ms)
{
    if (c->state == TCP_ST_SYN_SENT) {
        tcp_emit_conn(net, c, c->snd_una, TCP_SYN, NULL, 0, now_ms);
        return;
    }
    if (c->state == TCP_ST_SYN_RCVD) {
        tcp_emit_conn(net, c, c->snd_una, TCP_SYN | TCP_ACK, NULL, 0, now_ms);
        return;
    }
    if (c->tx_len > 0) {
        uint32_t seg_len = c->tx_len < c->eff_mss ? c->tx_len : c->eff_mss;
        uint8_t buf[WG_TCP_MAX_SEG_DATA];
        tcp_tx_read(c, 0, buf, seg_len);
        tcp_emit_conn(net, c, c->snd_una, TCP_ACK | TCP_PSH, buf, seg_len, now_ms);
        return;
    }
    if (c->fin_sent && c->snd_una == c->fin_seq) {
        tcp_emit_conn(net, c, c->fin_seq, TCP_FIN | TCP_ACK, NULL, 0, now_ms);
    }
}

static void tcp_flush_ooo(tcp_conn_t *c)
{
    int progressed = 1;
    while (progressed) {
        progressed = 0;
        for (int i = 0; i < WG_TCP_OOO_SLOTS; i++) {
            tcp_ooo_seg_t *s = &c->ooo[i];
            if (!s->used) continue;
            uint32_t seg_end = s->seq + s->len;
            if (seq_le(seg_end, c->rcv_nxt)) {
                s->used = 0;
                continue;
            }
            if (seq_le(s->seq, c->rcv_nxt) && seq_gt(seg_end, c->rcv_nxt)) {
                uint32_t skip = c->rcv_nxt - s->seq;
                uint32_t take = s->len - skip;
                uint32_t wrote = tcp_rx_write(c, s->data + skip, take);
                c->rcv_nxt += wrote;
                if (wrote == take) {
                    s->used = 0;
                    progressed = 1;
                }
            }
        }
    }
}

static void tcp_store_ooo(tcp_conn_t *c, uint32_t seq, const uint8_t *data, size_t len)
{
    if (len == 0 || len > WG_TCP_MAX_SEG_DATA) return;
    for (int i = 0; i < WG_TCP_OOO_SLOTS; i++) {
        if (c->ooo[i].used && c->ooo[i].seq == seq && c->ooo[i].len >= len) {
            return;
        }
    }
    int slot = -1;
    for (int i = 0; i < WG_TCP_OOO_SLOTS; i++) {
        if (!c->ooo[i].used) { slot = i; break; }
    }
    if (slot < 0) return;
    c->ooo[slot].used = 1;
    c->ooo[slot].seq = seq;
    c->ooo[slot].len = (uint16_t)len;
    memcpy(c->ooo[slot].data, data, len);
}

static void tcp_parse_options(const uint8_t *opts, size_t opt_len, uint16_t *mss_out, int *has_ws_out, uint8_t *ws_out)
{
    size_t i = 0;
    while (i < opt_len) {
        uint8_t kind = opts[i];
        if (kind == 0) break;
        if (kind == 1) { i++; continue; }
        if (i + 1 >= opt_len) break;
        uint8_t olen = opts[i + 1];
        if (olen < 2 || i + olen > opt_len) break;
        if (kind == 2 && olen == 4 && mss_out) {
            *mss_out = tailwg_load_be16(opts + i + 2);
        } else if (kind == 3 && olen == 3 && has_ws_out && ws_out) {
            *has_ws_out = 1;
            *ws_out = opts[i + 2] > 14u ? 14u : opts[i + 2];
        }
        i += olen;
    }
}

static int tcp_has_listener(const tailwg_net_t *net, uint16_t port)
{
    for (size_t i = 0; i < net->listener_count; i++) {
        if (net->listeners[i] == port) return 1;
    }
    return 0;
}

static tcp_conn_t *tcp_alloc_conn(tailwg_net_t *net)
{
    for (int i = 0; i < WG_NET_MAX_CONNS; i++) {
        if (net->conns[i].state == TCP_ST_FREE) return &net->conns[i];
    }
    return NULL;
}

static uint32_t tcp_initial_seq(void)
{
    uint32_t isn = 0;
    if (tailwg_random_bytes((uint8_t *)&isn, 4) != 0) {
        isn = (uint32_t)tailwg_now_ms() * 2654435761u;
    }
    return isn;
}

static void tcp_init_mss(tailwg_net_t *net, tcp_conn_t *c, uint16_t peer_mss)
{
    uint16_t local_mss = (net->mtu > 40u) ? (uint16_t)(net->mtu - 40u) : 1200u;
    if (local_mss > WG_TCP_MAX_SEG_DATA) local_mss = WG_TCP_MAX_SEG_DATA;
    c->peer_mss = peer_mss ? peer_mss : 536u;
    c->eff_mss = c->peer_mss < local_mss ? c->peer_mss : local_mss;
    if (c->eff_mss < 256u) c->eff_mss = 256u;
    c->cwnd = (uint32_t)c->eff_mss * 16u;
    c->ssthresh = WG_TCP_BUF_SIZE;
    c->rto_ms = WG_TCP_RTO_INIT_MS;
}

static void tcp_handle_input(tailwg_net_t *net, uint32_t src_ip_be, const uint8_t *seg, size_t seg_len, uint64_t now_ms)
{
    if (seg_len < 20) return;
    size_t hdr_len = (size_t)((seg[12] >> 4) * 4u);
    if (hdr_len < 20 || hdr_len > seg_len) return;
    if (l4_csum(src_ip_be, net->local_ip_be, 6u, seg, seg_len) != 0) return;

    uint16_t src_port = tailwg_load_be16(seg + 0);
    uint16_t dst_port = tailwg_load_be16(seg + 2);
    uint32_t seq = tailwg_load_be32(seg + 4);
    uint32_t ack = tailwg_load_be32(seg + 8);
    uint8_t flags = seg[13];
    uint16_t win = tailwg_load_be16(seg + 14);
    const uint8_t *opts = seg + 20;
    size_t opt_len = hdr_len - 20u;
    const uint8_t *payload = seg + hdr_len;
    size_t payload_len = seg_len - hdr_len;

    tcp_conn_t *c = NULL;
    for (int i = 0; i < WG_NET_MAX_CONNS; i++) {
        tcp_conn_t *cand = &net->conns[i];
        if (cand->state != TCP_ST_FREE &&
            cand->remote_ip_be == src_ip_be &&
            cand->remote_port == src_port &&
            cand->local_port == dst_port) {
            c = cand;
            break;
        }
    }

    if (!c) {
        if (flags & TCP_RST) return;
        if ((flags & TCP_SYN) && !(flags & TCP_ACK) && tcp_has_listener(net, dst_port)) {
            c = tcp_alloc_conn(net);
            if (!c) return;
            tcp_clear_conn(c);
            uint16_t peer_mss = 0;
            int has_ws = 0;
            uint8_t peer_ws = 0;
            tcp_parse_options(opts, opt_len, &peer_mss, &has_ws, &peer_ws);
            c->state = TCP_ST_SYN_RCVD;
            c->local_ip_be = net->local_ip_be;
            c->remote_ip_be = src_ip_be;
            c->local_port = dst_port;
            c->remote_port = src_port;
            c->rcv_nxt = seq + 1u;
            uint32_t isn = tcp_initial_seq();
            c->snd_una = isn;
            c->snd_nxt = isn + 1u;
            c->wscale_ok = has_ws;
            c->snd_wscale = has_ws ? peer_ws : 0u;
            c->rcv_wscale = has_ws ? (uint8_t)WG_TCP_WIN_SCALE : 0u;
            c->snd_wnd = (uint32_t)win;
            tcp_init_mss(net, c, peer_mss);
            tcp_emit_conn(net, c, isn, TCP_SYN | TCP_ACK, NULL, 0, now_ms);
            tcp_arm_rto(c, now_ms);
            return;
        }
        /* Reject unexpected segment with RST */
        uint32_t r_seq = (flags & TCP_ACK) ? ack : 0;
        uint32_t r_ack = seq + (uint32_t)payload_len + ((flags & TCP_SYN) ? 1u : 0u) + ((flags & TCP_FIN) ? 1u : 0u);
        tcp_emit_raw(net, src_ip_be, dst_port, src_port, r_seq, r_ack,
                     (flags & TCP_ACK) ? TCP_RST : (TCP_RST | TCP_ACK), 0, NULL, 0, NULL, 0, now_ms);
        return;
    }

    c->last_activity_ms = now_ms;

    if (flags & TCP_RST) {
        if (!c->notified_closed) {
            c->notified_closed = 1;
            tcp_notify(net, c, TAILWG_TCP_EVT_ERROR | TAILWG_TCP_EVT_CLOSED);
        }
        tcp_clear_conn(c);
        return;
    }

    if (c->state == TCP_ST_SYN_SENT) {
        if ((flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) && ack == c->snd_nxt) {
            uint16_t peer_mss = 0;
            int has_ws = 0;
            uint8_t peer_ws = 0;
            tcp_parse_options(opts, opt_len, &peer_mss, &has_ws, &peer_ws);
            c->snd_una = ack;
            c->rcv_nxt = seq + 1u;
            c->wscale_ok = has_ws;
            c->snd_wscale = has_ws ? peer_ws : 0u;
            c->rcv_wscale = has_ws ? (uint8_t)WG_TCP_WIN_SCALE : 0u;
            c->snd_wnd = (uint32_t)win;
            tcp_init_mss(net, c, peer_mss);
            c->state = TCP_ST_ESTABLISHED;
            c->rto_deadline_ms = 0;
            c->rto_retries = 0;
            tcp_emit_conn(net, c, c->snd_nxt, TCP_ACK, NULL, 0, now_ms);
            c->notified_connected = 1;
            tcp_notify(net, c, TAILWG_TCP_EVT_CONNECTED | TAILWG_TCP_EVT_WRITABLE);
            tcp_flush_tx(net, c, now_ms);
        }
        return;
    }

    if (c->state == TCP_ST_SYN_RCVD) {
        if ((flags & TCP_ACK) && ack == c->snd_nxt) {
            c->snd_una = ack;
            c->snd_wnd = ((uint32_t)win) << c->snd_wscale;
            c->state = TCP_ST_ESTABLISHED;
            c->rto_deadline_ms = 0;
            c->rto_retries = 0;
            c->notified_connected = 1;
            if (net->cbs.on_tcp_accept) {
                net->cbs.on_tcp_accept(net->cbs.user_data, tcp_conn_id(net, c),
                                       c->remote_ip_be, c->remote_port, c->local_port);
            }
            /* on_tcp_accept may synchronously abort and clear this slot. */
            if (c->state == TCP_ST_FREE) {
                return;
            }
            /* Fall through in case the ACK also carries payload. */
        } else if (flags & TCP_SYN) {
            tcp_emit_conn(net, c, c->snd_una, TCP_SYN | TCP_ACK, NULL, 0, now_ms);
            return;
        } else {
            return;
        }
    }

    uint32_t events = 0;

    /* Process ACK */
    if (flags & TCP_ACK) {
        uint32_t new_wnd = ((uint32_t)win) << c->snd_wscale;
        int wnd_opened = (new_wnd > c->snd_wnd);
        c->snd_wnd = new_wnd;

        if (seq_gt(ack, c->snd_una) && seq_le(ack, c->snd_nxt)) {
            uint32_t acked = ack - c->snd_una;
            c->snd_una = ack;
            c->dup_acks = 0;
            c->last_ack = ack;
            c->rto_retries = 0;

            uint32_t data_acked = acked;
            if (c->fin_sent && seq_gt(ack, c->fin_seq)) {
                data_acked = acked - 1u;
            }
            if (data_acked > c->tx_len) data_acked = c->tx_len;
            if (data_acked > 0) {
                c->tx_head = (c->tx_head + data_acked) & WG_TCP_BUF_MASK;
                c->tx_len -= data_acked;
                events |= TAILWG_TCP_EVT_WRITABLE;
            }

            if (c->rtt_measuring && seq_ge(ack, c->rtt_seq)) {
                tcp_update_rtt(c, now_ms >= c->rtt_sent_ms ? (now_ms - c->rtt_sent_ms) : 0);
                c->rtt_measuring = 0;
            }

            if (c->cwnd < c->ssthresh) {
                c->cwnd += (uint32_t)c->eff_mss;
                if (c->cwnd > WG_TCP_BUF_SIZE) c->cwnd = WG_TCP_BUF_SIZE;
            } else {
                uint32_t inc = ((uint32_t)c->eff_mss * (uint32_t)c->eff_mss) / (c->cwnd ? c->cwnd : 1u);
                c->cwnd += inc ? inc : 1u;
                if (c->cwnd > WG_TCP_BUF_SIZE) c->cwnd = WG_TCP_BUF_SIZE;
            }

            if (c->snd_una == c->snd_nxt) {
                c->rto_deadline_ms = 0;
            } else {
                tcp_arm_rto(c, now_ms);
            }

            if (c->fin_sent && seq_gt(ack, c->fin_seq)) {
                if (c->state == TCP_ST_FIN_WAIT_1) {
                    c->state = TCP_ST_FIN_WAIT_2;
                } else if (c->state == TCP_ST_CLOSING) {
                    c->state = TCP_ST_TIME_WAIT;
                    c->time_wait_deadline_ms = now_ms + WG_TCP_TIME_WAIT_MS;
                } else if (c->state == TCP_ST_LAST_ACK) {
                    if (!c->notified_closed) {
                        c->notified_closed = 1;
                        tcp_notify(net, c, TAILWG_TCP_EVT_CLOSED);
                    }
                    tcp_clear_conn(c);
                    return;
                }
            }
        } else if (ack == c->snd_una && payload_len == 0 && !(flags & TCP_FIN)) {
            if (wnd_opened) {
                events |= TAILWG_TCP_EVT_WRITABLE;
            } else if (c->tx_len > 0 && seq_lt(c->snd_una, c->snd_nxt)) {
                c->dup_acks++;
                if (c->dup_acks == 3) {
                    c->ssthresh = c->cwnd / 2u;
                    if (c->ssthresh < (uint32_t)c->eff_mss * 4u) c->ssthresh = (uint32_t)c->eff_mss * 4u;
                    c->cwnd = c->ssthresh;
                    tcp_retransmit_first(net, c, now_ms);
                    c->rtt_measuring = 0;
                    tcp_arm_rto(c, now_ms);
                }
            }
        }
    }

    /* Process payload */
    int send_ack = 0;
    if (payload_len > 0 && c->state != TCP_ST_TIME_WAIT) {
        if (seq_le(seq, c->rcv_nxt) && seq_gt(seq + (uint32_t)payload_len, c->rcv_nxt)) {
            uint32_t skip = c->rcv_nxt - seq;
            uint32_t take = (uint32_t)payload_len - skip;
            uint32_t wrote = tcp_rx_write(c, payload + skip, take);
            c->rcv_nxt += wrote;
            if (wrote > 0) events |= TAILWG_TCP_EVT_READABLE;
            uint32_t prev_rcv = c->rcv_nxt;
            tcp_flush_ooo(c);
            if (c->rcv_nxt != prev_rcv) events |= TAILWG_TCP_EVT_READABLE;
            send_ack = 1;
        } else if (seq_gt(seq, c->rcv_nxt)) {
            uint32_t diff = seq - c->rcv_nxt;
            if (diff < WG_TCP_BUF_SIZE) {
                tcp_store_ooo(c, seq, payload, payload_len);
            }
            send_ack = 1;
        } else {
            /* Duplicate or old segment: reply with current ACK */
            send_ack = 1;
        }
    }

    /* Process FIN */
    if ((flags & TCP_FIN) && !c->got_fin) {
        uint32_t fin_seq = seq + (uint32_t)payload_len;
        if (fin_seq == c->rcv_nxt) {
            c->got_fin = 1;
            c->rcv_fin_seq = fin_seq;
            c->rcv_nxt += 1u;
            send_ack = 1;
            events |= TAILWG_TCP_EVT_READABLE | TAILWG_TCP_EVT_CLOSED;
            c->notified_closed = 1;
            if (c->state == TCP_ST_ESTABLISHED) {
                c->state = TCP_ST_CLOSE_WAIT;
            } else if (c->state == TCP_ST_FIN_WAIT_1) {
                c->state = TCP_ST_CLOSING;
            } else if (c->state == TCP_ST_FIN_WAIT_2) {
                c->state = TCP_ST_TIME_WAIT;
                c->time_wait_deadline_ms = now_ms + WG_TCP_TIME_WAIT_MS;
            }
        } else {
            send_ack = 1;
        }
    } else if ((flags & TCP_FIN) && c->got_fin) {
        send_ack = 1;
    }

    /* Emit ACK if needed (before flushing TX, or flush TX will piggyback). */
    if (send_ack) {
        tcp_emit_conn(net, c, c->snd_nxt, TCP_ACK, NULL, 0, now_ms);
    }

    tcp_flush_tx(net, c, now_ms);
    if (events) tcp_notify(net, c, events);
}

static void icmp_handle_input(tailwg_net_t *net, uint32_t src_ip_be, const uint8_t *icmp, size_t len, uint64_t now_ms)
{
    if (len < 8 || icmp[0] != 8u || icmp[1] != 0u) return;
    if (inet_csum_acc(0, icmp, len) != 0) return;
    uint8_t reply[1500];
    if (len > sizeof(reply)) return;
    memcpy(reply, icmp, len);
    reply[0] = 0u; /* Echo Reply */
    reply[2] = reply[3] = 0;
    tailwg_store_be16(reply + 2, inet_csum_acc(0, reply, len));
    emit_ip(net, src_ip_be, 1u, reply, len, now_ms);
}

static void udp_handle_input(tailwg_net_t *net, uint32_t src_ip_be, const uint8_t *udp, size_t len)
{
    if (len < 8) return;
    uint16_t ulen = tailwg_load_be16(udp + 4);
    if (ulen < 8 || ulen > len) return;
    uint16_t csum = tailwg_load_be16(udp + 6);
    if (csum != 0 && l4_csum(src_ip_be, net->local_ip_be, 17u, udp, ulen) != 0) return;
    uint16_t src_port = tailwg_load_be16(udp + 0);
    uint16_t dst_port = tailwg_load_be16(udp + 2);
    if (net->cbs.on_udp_recv) {
        net->cbs.on_udp_recv(net->cbs.user_data, src_ip_be, src_port, dst_port, udp + 8, ulen - 8u);
    }
}

/* --- Public Userspace Net API --- */

tailwg_net_t *tailwg_net_create(uint32_t local_ip_be, uint16_t mtu, const tailwg_net_callbacks_t *cbs)
{
    if (!cbs) return NULL;
    tailwg_net_t *net = (tailwg_net_t *)calloc(1, sizeof(tailwg_net_t));
    if (!net) return NULL;
    net->local_ip_be = local_ip_be;
    net->mtu = (mtu >= 576u && mtu <= 1500u) ? mtu : TAILWG_DEFAULT_MTU;
    net->next_ephemeral = 40000u;
    net->cbs = *cbs;
    return net;
}

void tailwg_net_destroy(tailwg_net_t *net)
{
    free(net);
}

void tailwg_net_input_ip(tailwg_net_t *net, const uint8_t *ip_pkt, size_t len, uint64_t now_ms)
{
    if (!net || !ip_pkt || len < 20 || (ip_pkt[0] >> 4) != 4u) return;
    size_t ihl = (size_t)((ip_pkt[0] & 0x0Fu) * 4u);
    if (ihl < 20 || ihl > len) return;
    uint16_t total = tailwg_load_be16(ip_pkt + 2);
    if (total < ihl || total > len) return;
    if (inet_csum_acc(0, ip_pkt, ihl) != 0) return;

    uint32_t src_ip_be = 0, dst_ip_be = 0;
    memcpy(&src_ip_be, ip_pkt + 12, 4);
    memcpy(&dst_ip_be, ip_pkt + 16, 4);
    if (dst_ip_be != net->local_ip_be) return;

    uint8_t proto = ip_pkt[9];
    const uint8_t *l4 = ip_pkt + ihl;
    size_t l4_len = (size_t)total - ihl;

    if (proto == 1u) {
        icmp_handle_input(net, src_ip_be, l4, l4_len, now_ms);
    } else if (proto == 17u) {
        udp_handle_input(net, src_ip_be, l4, l4_len);
    } else if (proto == 6u) {
        tcp_handle_input(net, src_ip_be, l4, l4_len, now_ms);
    }
}

void tailwg_net_tick(tailwg_net_t *net, uint64_t now_ms)
{
    if (!net) return;
    for (int i = 0; i < WG_NET_MAX_CONNS; i++) {
        tcp_conn_t *c = &net->conns[i];
        if (c->state == TCP_ST_FREE) continue;

        if (c->state == TCP_ST_TIME_WAIT) {
            if (now_ms >= c->time_wait_deadline_ms) {
                tcp_clear_conn(c);
            }
            continue;
        }

        if (c->rto_deadline_ms != 0 && now_ms >= c->rto_deadline_ms) {
            c->rto_retries++;
            if (c->rto_retries > 10) {
                if (!c->notified_closed) {
                    c->notified_closed = 1;
                    tcp_notify(net, c, TAILWG_TCP_EVT_ERROR | TAILWG_TCP_EVT_CLOSED);
                }
                tcp_clear_conn(c);
                continue;
            }
            c->rto_ms *= 2u;
            if (c->rto_ms > WG_TCP_RTO_MAX_MS) c->rto_ms = WG_TCP_RTO_MAX_MS;
            c->ssthresh = c->cwnd / 2u;
            if (c->ssthresh < (uint32_t)c->eff_mss * 2u) c->ssthresh = (uint32_t)c->eff_mss * 2u;
            c->cwnd = (uint32_t)c->eff_mss * 2u;
            c->rtt_measuring = 0;
            tcp_retransmit_first(net, c, now_ms);
            tcp_arm_rto(c, now_ms);
            continue;
        }

        /* Zero-window probe */
        if (c->state == TCP_ST_ESTABLISHED && c->tx_len > 0 && c->snd_wnd == 0 &&
            now_ms >= c->last_persist_ms &&
            (now_ms - c->last_persist_ms) >= WG_TCP_PERSIST_MS) {
            uint8_t b = 0;
            tcp_tx_read(c, 0, &b, 1);
            tcp_emit_conn(net, c, c->snd_una, TCP_ACK, &b, 1, now_ms);
            if (c->snd_nxt == c->snd_una) c->snd_nxt = c->snd_una + 1u;
            c->last_persist_ms = now_ms;
            continue;
        }

        if (c->last_activity_ms != 0 && now_ms >= c->last_activity_ms &&
            (now_ms - c->last_activity_ms) >= WG_TCP_IDLE_TIMEOUT) {
            if (!c->notified_closed) {
                c->notified_closed = 1;
                tcp_notify(net, c, TAILWG_TCP_EVT_ERROR | TAILWG_TCP_EVT_CLOSED);
            }
            tcp_clear_conn(c);
        }
    }
}

int tailwg_net_send_udp(tailwg_net_t *net,
                        uint16_t src_port,
                        uint32_t dst_ip_be,
                        uint16_t dst_port,
                        const uint8_t *data,
                        size_t len,
                        uint64_t now_ms)
{
    if (!net || len > 1600u) return -1;
    uint8_t udp[1608];
    size_t ulen = 8u + len;
    tailwg_store_be16(udp + 0, src_port);
    tailwg_store_be16(udp + 2, dst_port);
    tailwg_store_be16(udp + 4, (uint16_t)ulen);
    udp[6] = udp[7] = 0;
    if (len > 0 && data) memcpy(udp + 8, data, len);
    uint16_t csum = l4_csum(net->local_ip_be, dst_ip_be, 17u, udp, ulen);
    tailwg_store_be16(udp + 6, csum == 0 ? 0xFFFFu : csum);
    emit_ip(net, dst_ip_be, 17u, udp, ulen, now_ms);
    return 0;
}

int tailwg_net_tcp_listen(tailwg_net_t *net, uint16_t local_port)
{
    if (!net || local_port == 0) return -1;
    if (tcp_has_listener(net, local_port)) return 0;
    if (net->listener_count >= WG_NET_MAX_LISTENERS) return -1;
    net->listeners[net->listener_count++] = local_port;
    return 0;
}

int tailwg_net_tcp_connect(tailwg_net_t *net, uint32_t dst_ip_be, uint16_t dst_port, uint64_t now_ms)
{
    if (!net || dst_port == 0) return -1;
    tcp_conn_t *c = tcp_alloc_conn(net);
    if (!c) return -1;
    tcp_clear_conn(c);

    uint16_t local_port = 0;
    for (int tries = 0; tries < 2048; tries++) {
        uint16_t cand = net->next_ephemeral++;
        if (cand < 40000u || cand > 64000u) {
            net->next_ephemeral = 40000u;
            cand = net->next_ephemeral++;
        }
        int used = 0;
        for (int i = 0; i < WG_NET_MAX_CONNS; i++) {
            if (net->conns[i].state != TCP_ST_FREE &&
                net->conns[i].local_port == cand &&
                net->conns[i].remote_ip_be == dst_ip_be &&
                net->conns[i].remote_port == dst_port) {
                used = 1;
                break;
            }
        }
        if (!used) { local_port = cand; break; }
    }
    if (local_port == 0) return -1;

    uint32_t isn = tcp_initial_seq();
    c->state = TCP_ST_SYN_SENT;
    c->local_ip_be = net->local_ip_be;
    c->remote_ip_be = dst_ip_be;
    c->local_port = local_port;
    c->remote_port = dst_port;
    c->snd_una = isn;
    c->snd_nxt = isn + 1u;
    c->rcv_wscale = (uint8_t)WG_TCP_WIN_SCALE;
    c->wscale_ok = 0;
    tcp_init_mss(net, c, 1260u);
    tcp_emit_conn(net, c, isn, TCP_SYN, NULL, 0, now_ms);
    tcp_arm_rto(c, now_ms);
    return tcp_conn_id(net, c);
}

int tailwg_net_tcp_send(tailwg_net_t *net, int conn_id, const uint8_t *data, size_t len, uint64_t now_ms)
{
    if (!net || conn_id < 0 || conn_id >= WG_NET_MAX_CONNS) return -1;
    tcp_conn_t *c = &net->conns[conn_id];
    if (c->state != TCP_ST_ESTABLISHED && c->state != TCP_ST_CLOSE_WAIT) return -1;
    if (c->app_closed) return -1;
    uint32_t free_space = WG_TCP_BUF_SIZE - c->tx_len;
    if (free_space == 0 || len == 0) return 0;
    uint32_t put = (uint32_t)(len > free_space ? free_space : len);
    uint32_t tail = (c->tx_head + c->tx_len) & WG_TCP_BUF_MASK;
    uint32_t first = WG_TCP_BUF_SIZE - tail;
    if (first >= put) {
        memcpy(c->tx_buf + tail, data, put);
    } else {
        memcpy(c->tx_buf + tail, data, first);
        memcpy(c->tx_buf, data + first, put - first);
    }
    c->tx_len += put;
    tcp_flush_tx(net, c, now_ms);
    return (int)put;
}

int tailwg_net_tcp_recv(tailwg_net_t *net, int conn_id, uint8_t *buf, size_t cap, uint64_t now_ms)
{
    if (!net || conn_id < 0 || conn_id >= WG_NET_MAX_CONNS || !buf || cap == 0) return -1;
    tcp_conn_t *c = &net->conns[conn_id];
    if (c->state == TCP_ST_FREE) return -1;
    if (c->rx_len == 0) {
        return c->got_fin ? 0 : -2; /* -2 = EAGAIN */
    }
    uint32_t take = (uint32_t)(cap > c->rx_len ? c->rx_len : cap);
    uint32_t old_free = WG_TCP_BUF_SIZE - c->rx_len;
    uint32_t first = WG_TCP_BUF_SIZE - c->rx_head;
    if (first >= take) {
        memcpy(buf, c->rx_buf + c->rx_head, take);
    } else {
        memcpy(buf, c->rx_buf + c->rx_head, first);
        memcpy(buf + first, c->rx_buf, take - first);
    }
    c->rx_head = (c->rx_head + take) & WG_TCP_BUF_MASK;
    c->rx_len -= take;
    /* Send window update ACK if buffer freed up meaningfully. */
    uint32_t new_free = WG_TCP_BUF_SIZE - c->rx_len;
    if (c->state == TCP_ST_ESTABLISHED &&
        (old_free < WG_TCP_BUF_SIZE / 4u && new_free >= WG_TCP_BUF_SIZE / 2u)) {
        tcp_emit_conn(net, c, c->snd_nxt, TCP_ACK, NULL, 0, now_ms);
    }
    return (int)take;
}

int tailwg_net_tcp_close(tailwg_net_t *net, int conn_id, uint64_t now_ms)
{
    if (!net || conn_id < 0 || conn_id >= WG_NET_MAX_CONNS) return -1;
    tcp_conn_t *c = &net->conns[conn_id];
    if (c->state == TCP_ST_FREE) return 0;
    c->app_closed = 1;
    if (c->state == TCP_ST_SYN_SENT || c->state == TCP_ST_SYN_RCVD) {
        tcp_emit_conn(net, c, c->snd_nxt, TCP_RST, NULL, 0, now_ms);
        tcp_clear_conn(c);
        return 0;
    }
    if (c->state == TCP_ST_ESTABLISHED) {
        c->state = TCP_ST_FIN_WAIT_1;
        tcp_flush_tx(net, c, now_ms);
    } else if (c->state == TCP_ST_CLOSE_WAIT) {
        c->state = TCP_ST_LAST_ACK;
        tcp_flush_tx(net, c, now_ms);
    }
    return 0;
}

int tailwg_net_tcp_abort(tailwg_net_t *net, int conn_id, uint64_t now_ms)
{
    if (!net || conn_id < 0 || conn_id >= WG_NET_MAX_CONNS) return -1;
    tcp_conn_t *c = &net->conns[conn_id];
    if (c->state == TCP_ST_FREE) return 0;
    tcp_emit_conn(net, c, c->snd_nxt, TCP_RST, NULL, 0, now_ms);
    tcp_clear_conn(c);
    return 0;
}

int tailwg_net_tcp_remote(const tailwg_net_t *net, int conn_id, uint32_t *ip_be, uint16_t *port)
{
    if (!net || conn_id < 0 || conn_id >= WG_NET_MAX_CONNS) return -1;
    const tcp_conn_t *c = &net->conns[conn_id];
    if (c->state == TCP_ST_FREE) return -1;
    if (ip_be) *ip_be = c->remote_ip_be;
    if (port) *port = c->remote_port;
    return 0;
}

int tailwg_net_tcp_is_writable(const tailwg_net_t *net, int conn_id)
{
    if (!net || conn_id < 0 || conn_id >= WG_NET_MAX_CONNS) return 0;
    const tcp_conn_t *c = &net->conns[conn_id];
    return (c->state == TCP_ST_ESTABLISHED || c->state == TCP_ST_CLOSE_WAIT) &&
           !c->app_closed && c->tx_len < WG_TCP_BUF_SIZE;
}

int tailwg_net_tcp_is_readable(const tailwg_net_t *net, int conn_id)
{
    if (!net || conn_id < 0 || conn_id >= WG_NET_MAX_CONNS) return 0;
    const tcp_conn_t *c = &net->conns[conn_id];
    return c->state != TCP_ST_FREE && (c->rx_len > 0 || c->got_fin);
}
