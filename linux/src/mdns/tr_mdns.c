#include "mdns/tr_mdns.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define TR_MDNS_ADDR "224.0.0.251"
#define TR_MDNS_PORT 5353
#define TR_MDNS_TTL 120u
#define TR_MDNS_LEGACY_TTL 10u
#define TR_MDNS_SVC_TYPE "_tailremote._tcp.local"
#define TR_MDNS_META_TYPE "_services._dns-sd._udp.local"

#define DNS_TYPE_A 1u
#define DNS_TYPE_PTR 12u
#define DNS_TYPE_TXT 16u
#define DNS_TYPE_SRV 33u
#define DNS_TYPE_ANY 255u
#define DNS_CLASS_IN 0x0001u
#define DNS_CLASS_FLUSH 0x8001u

struct tr_mdns {
    tr_mdns_config_t cfg;
    int sock_fd;
    int wake_rd;
    int wake_wr;
    pthread_t thread;
    bool thread_started;
};

typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t pos;
    bool overflow;
} dns_writer_t;

static void w_u8(dns_writer_t *w, uint8_t v) {
    if (w->overflow || w->cap - w->pos < 1u) {
        w->overflow = true;
        return;
    }
    w->buf[w->pos++] = v;
}

static void w_u16(dns_writer_t *w, uint16_t v) {
    if (w->overflow || w->cap - w->pos < 2u) {
        w->overflow = true;
        return;
    }
    w->buf[w->pos++] = (uint8_t)(v >> 8);
    w->buf[w->pos++] = (uint8_t)(v & 0xFFu);
}

static void w_u32(dns_writer_t *w, uint32_t v) {
    if (w->overflow || w->cap - w->pos < 4u) {
        w->overflow = true;
        return;
    }
    w->buf[w->pos++] = (uint8_t)((v >> 24) & 0xFFu);
    w->buf[w->pos++] = (uint8_t)((v >> 16) & 0xFFu);
    w->buf[w->pos++] = (uint8_t)((v >> 8) & 0xFFu);
    w->buf[w->pos++] = (uint8_t)(v & 0xFFu);
}

static void w_bytes(dns_writer_t *w, const void *data, size_t len) {
    if (w->overflow || len > w->cap - w->pos) {
        w->overflow = true;
        return;
    }
    if (len > 0) {
        memcpy(w->buf + w->pos, data, len);
        w->pos += len;
    }
}

static void w_name(dns_writer_t *w, const char *dotted) {
    if (!dotted) {
        w->overflow = true;
        return;
    }
    const char *p = dotted;
    size_t wire_len = 0;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        if (len == 0 || len > 63u || wire_len + 1u + len > 254u) {
            w->overflow = true;
            return;
        }
        wire_len += 1u + len;
        w_u8(w, (uint8_t)len);
        w_bytes(w, p, len);
        if (!dot) break;
        p = dot + 1;
    }
    w_u8(w, 0);
}

static void sanitize_instance_label(const char *raw, char *out, size_t cap) {
    size_t n = 0;
    if (raw) {
        while (*raw == ' ' || *raw == '\t' || *raw == '\r' || *raw == '\n') raw++;
        for (const unsigned char *p = (const unsigned char *)raw; *p && n + 1 < cap && n < 63; ++p) {
            unsigned char c = *p;
            if (c < 0x20 || c == 0x7F) continue;
            out[n++] = (c == '.') ? '-' : (char)c;
        }
        while (n > 0 && (out[n - 1] == ' ' || out[n - 1] == '\t')) n--;
    }
    if (n == 0) {
        snprintf(out, cap, "Linux");
    } else {
        out[n] = '\0';
    }
}

static void sanitize_host_label(const char *raw, char *out, size_t cap) {
    size_t n = 0;
    bool prev_dash = true;
    if (raw) {
        for (const unsigned char *p = (const unsigned char *)raw; *p && n + 1 < cap && n < 63; ++p) {
            unsigned char c = *p;
            if (isalnum(c)) {
                out[n++] = (char)tolower(c);
                prev_dash = false;
            } else if (!prev_dash && (c == '-' || c == '_' || c == ' ' || c == '.')) {
                out[n++] = '-';
                prev_dash = true;
            }
        }
        while (n > 0 && out[n - 1] == '-') n--;
    }
    if (n == 0) {
        snprintf(out, cap, "linux-host");
    } else {
        out[n] = '\0';
    }
}

typedef struct {
    char display_name[128];
    char device_id[128];
    char host_key[44];
    char instance_fqdn[192];
    char host_fqdn[128];
    char host_ip[64];
    char scheme[16];
    char url[256];
    uint16_t port;
    uint32_t ipv4_net;
    bool has_ipv4;
    bool has_direct;
} mdns_names_t;

static void trim_ascii_copy(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0) return;
    dst[0] = '\0';
    if (!src) return;
    while (*src == ' ' || *src == '\t' || *src == '\r' || *src == '\n') src++;
    size_t len = strlen(src);
    while (len > 0 && (src[len - 1] == ' ' || src[len - 1] == '\t' ||
                       src[len - 1] == '\r' || src[len - 1] == '\n')) {
        len--;
    }
    if (len >= cap) len = cap - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static void prepare_names(const tr_mdns_config_t *cfg, mdns_names_t *out) {
    memset(out, 0, sizeof(*out));
    char inst_label[64];
    char host_label[64];
    sanitize_instance_label(cfg->display_name, inst_label, sizeof(inst_label));
    sanitize_host_label(cfg->display_name, host_label, sizeof(host_label));

    snprintf(out->display_name, sizeof(out->display_name), "%s",
             cfg->display_name[0] ? cfg->display_name : "Linux");
    trim_ascii_copy(cfg->host_key, out->host_key, sizeof(out->host_key));
    trim_ascii_copy(cfg->device_id, out->device_id, sizeof(out->device_id));
    snprintf(out->instance_fqdn, sizeof(out->instance_fqdn), "%s.%s", inst_label, TR_MDNS_SVC_TYPE);
    snprintf(out->host_fqdn, sizeof(out->host_fqdn), "%s.local", host_label);
    trim_ascii_copy(cfg->url, out->url, sizeof(out->url));
    char trimmed_scheme[16];
    trim_ascii_copy(cfg->scheme, trimmed_scheme, sizeof(trimmed_scheme));
    char trimmed_ip[64];
    trim_ascii_copy(cfg->host_ip, trimmed_ip, sizeof(trimmed_ip));
    out->has_direct = (out->url[0] == '\0') || (trimmed_ip[0] != '\0' && trimmed_scheme[0] != '\0');
    if (out->has_direct) {
        snprintf(out->scheme, sizeof(out->scheme), "%s",
                 trimmed_scheme[0] ? trimmed_scheme : "http");
    }
    out->port = cfg->port;

    if (out->has_direct && trimmed_ip[0]) {
        struct in_addr a;
        if (inet_pton(AF_INET, trimmed_ip, &a) == 1) {
            snprintf(out->host_ip, sizeof(out->host_ip), "%s", trimmed_ip);
            out->ipv4_net = a.s_addr;
            out->has_ipv4 = true;
        }
    }
}

static void w_rr_ptr(dns_writer_t *w, const char *owner, const char *target, uint32_t ttl) {
    w_name(w, owner);
    w_u16(w, DNS_TYPE_PTR);
    w_u16(w, DNS_CLASS_IN);
    w_u32(w, ttl);
    size_t rdlen_pos = w->pos;
    w_u16(w, 0);
    size_t rdata_start = w->pos;
    w_name(w, target);
    if (!w->overflow) {
        size_t rdlen_sz = w->pos - rdata_start;
        if (rdlen_sz > 0xFFFFu) {
            w->overflow = true;
            return;
        }
        uint16_t rdlen = (uint16_t)rdlen_sz;
        w->buf[rdlen_pos] = (uint8_t)(rdlen >> 8);
        w->buf[rdlen_pos + 1] = (uint8_t)(rdlen & 0xFFu);
    }
}

static void w_rr_srv(dns_writer_t *w, const mdns_names_t *n, uint32_t ttl) {
    w_name(w, n->instance_fqdn);
    w_u16(w, DNS_TYPE_SRV);
    w_u16(w, DNS_CLASS_FLUSH);
    w_u32(w, ttl);
    size_t rdlen_pos = w->pos;
    w_u16(w, 0);
    size_t rdata_start = w->pos;
    w_u16(w, 0);
    w_u16(w, 0);
    w_u16(w, n->port);
    w_name(w, n->host_fqdn);
    if (!w->overflow) {
        size_t rdlen_sz = w->pos - rdata_start;
        if (rdlen_sz > 0xFFFFu) {
            w->overflow = true;
            return;
        }
        uint16_t rdlen = (uint16_t)rdlen_sz;
        w->buf[rdlen_pos] = (uint8_t)(rdlen >> 8);
        w->buf[rdlen_pos + 1] = (uint8_t)(rdlen & 0xFFu);
    }
}

static void w_txt_kv(dns_writer_t *w, const char *k, const char *v) {
    char entry[256];
    int len = snprintf(entry, sizeof(entry), "%s=%s", k, v);
    if (len <= 0) return;
    if (len > 255) len = 255;
    w_u8(w, (uint8_t)len);
    w_bytes(w, entry, (size_t)len);
}

static void w_rr_txt(dns_writer_t *w, const mdns_names_t *n, uint32_t ttl) {
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)n->port);

    w_name(w, n->instance_fqdn);
    w_u16(w, DNS_TYPE_TXT);
    w_u16(w, DNS_CLASS_FLUSH);
    w_u32(w, ttl);
    size_t rdlen_pos = w->pos;
    w_u16(w, 0);
    size_t rdata_start = w->pos;

    w_txt_kv(w, "name", n->display_name);
    w_txt_kv(w, "os", "Linux");
    if (n->host_key[0]) w_txt_kv(w, "k", n->host_key);
    if (n->device_id[0]) {
        w_txt_kv(w, "id", n->device_id);
    }
    if (n->url[0]) {
        w_txt_kv(w, "url", n->url);
    }
    if (n->has_direct) {
        if (n->has_ipv4) {
            w_txt_kv(w, "host", n->host_ip);
        }
        w_txt_kv(w, "port", port_str);
        w_txt_kv(w, "scheme", n->scheme);
    }

    if (!w->overflow) {
        size_t rdlen_sz = w->pos - rdata_start;
        if (rdlen_sz > 0xFFFFu) {
            w->overflow = true;
            return;
        }
        uint16_t rdlen = (uint16_t)rdlen_sz;
        w->buf[rdlen_pos] = (uint8_t)(rdlen >> 8);
        w->buf[rdlen_pos + 1] = (uint8_t)(rdlen & 0xFFu);
    }
}

static void w_rr_a(dns_writer_t *w, const mdns_names_t *n, uint32_t ttl) {
    if (!n->has_ipv4) return;
    w_name(w, n->host_fqdn);
    w_u16(w, DNS_TYPE_A);
    w_u16(w, DNS_CLASS_FLUSH);
    w_u32(w, ttl);
    w_u16(w, 4);
    w_bytes(w, &n->ipv4_net, 4);
}

size_t tr_mdns_build_announce(const tr_mdns_config_t *cfg, uint32_t ttl,
                              uint8_t *out, size_t out_cap) {
    if (!cfg || cfg->port == 0 || !out || out_cap < 12) return 0;
    mdns_names_t n;
    prepare_names(cfg, &n);

    uint16_t ancount = (uint16_t)(3u + (n.has_ipv4 ? 1u : 0u));
    dns_writer_t w = {out, out_cap, 0, false};
    w_u16(&w, 0);
    w_u16(&w, 0x8400u);
    w_u16(&w, 0);
    w_u16(&w, ancount);
    w_u16(&w, 0);
    w_u16(&w, 0);

    w_rr_ptr(&w, TR_MDNS_SVC_TYPE, n.instance_fqdn, ttl);
    w_rr_srv(&w, &n, ttl);
    w_rr_txt(&w, &n, ttl);
    if (n.has_ipv4) {
        w_rr_a(&w, &n, ttl);
    }
    return w.overflow ? 0 : w.pos;
}

#define DNS_MAX_WIRE_NAME 255u
#define DNS_MAX_JUMPS 16

static bool dns_read_name(const uint8_t *pkt, size_t pkt_len, size_t *offset,
                          char *out, size_t out_cap) {
    if (!pkt || !offset || !out || out_cap == 0 || *offset >= pkt_len) return false;
    size_t start_pos = *offset;
    size_t pos = start_pos;
    size_t next_after = 0;
    bool jumped = false;
    size_t out_pos = 0;
    size_t wire_len = 0;
    uint16_t seen_ptrs[DNS_MAX_JUMPS];
    int jumps = 0;

    while (pos < pkt_len) {
        uint8_t len = pkt[pos];
        if (len == 0) {
            if (!jumped) next_after = pos + 1u;
            out[out_pos] = '\0';
            *offset = next_after;
            return true;
        }
        if ((len & 0xC0u) == 0xC0u) {
            if (pkt_len - pos < 2u || jumps >= DNS_MAX_JUMPS) return false;
            uint16_t ptr = (uint16_t)(((uint16_t)(len & 0x3Fu) << 8) | (uint16_t)pkt[pos + 1u]);
            if (ptr < 12u || (size_t)ptr >= pkt_len || (size_t)ptr == pos ||
                (size_t)ptr == start_pos) {
                return false;
            }
            for (int j = 0; j < jumps; ++j) {
                if (seen_ptrs[j] == ptr) return false;
            }
            seen_ptrs[jumps++] = ptr;
            if (!jumped) {
                next_after = pos + 2u;
                jumped = true;
            }
            pos = (size_t)ptr;
            continue;
        }
        if ((len & 0xC0u) != 0 || pkt_len - pos < 1u + (size_t)len) return false;
        if (wire_len + 1u + (size_t)len > DNS_MAX_WIRE_NAME - 1u) return false;
        wire_len += 1u + (size_t)len;
        if (out_pos > 0) {
            if (out_cap - out_pos <= 1u) return false;
            out[out_pos++] = '.';
        }
        if (out_cap - out_pos <= (size_t)len) return false;
        for (uint8_t i = 0; i < len; ++i) {
            uint8_t ch = pkt[pos + 1u + i];
            if (ch == 0) return false;
            out[out_pos++] = (char)tolower(ch);
        }
        pos += 1u + (size_t)len;
    }
    return false;
}

static bool ascii_ieq(const char *a, const char *b) {
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

size_t tr_mdns_handle_query(const tr_mdns_config_t *cfg,
                            const uint8_t *query, size_t query_len,
                            uint16_t src_port,
                            uint8_t *resp, size_t resp_cap,
                            bool *out_unicast) {
    if (out_unicast) *out_unicast = false;
    if (!cfg || cfg->port == 0 || !query || query_len < 12 || !resp || resp_cap < 12) return 0;

    uint16_t qid = (uint16_t)(((uint16_t)query[0] << 8) | (uint16_t)query[1]);
    uint16_t flags = (uint16_t)(((uint16_t)query[2] << 8) | (uint16_t)query[3]);
    uint16_t qdcount = (uint16_t)(((uint16_t)query[4] << 8) | (uint16_t)query[5]);

    if ((flags & 0x8000u) != 0 || (flags & 0x7800u) != 0 || qdcount == 0) return 0;

    mdns_names_t n;
    prepare_names(cfg, &n);

    bool ans_meta = false;
    bool ans_ptr = false;
    bool ans_srv = false;
    bool ans_txt = false;
    bool ans_a = false;
    bool qu_requested = false;

    size_t off = 12;
    for (uint16_t i = 0; i < qdcount; ++i) {
        char qname[256];
        if (!dns_read_name(query, query_len, &off, qname, sizeof(qname))) return 0;
        if (query_len - off < 4u) return 0;
        uint16_t qtype = (uint16_t)(((uint16_t)query[off] << 8) | (uint16_t)query[off + 1]);
        uint16_t qclass_raw = (uint16_t)(((uint16_t)query[off + 2] << 8) | (uint16_t)query[off + 3]);
        off += 4u;

        uint16_t qclass = (uint16_t)(qclass_raw & 0x7FFFu);
        if (qclass != DNS_CLASS_IN && qclass != DNS_TYPE_ANY) continue;

        bool matched = false;
        if (ascii_ieq(qname, TR_MDNS_META_TYPE) &&
            (qtype == DNS_TYPE_PTR || qtype == DNS_TYPE_ANY)) {
            ans_meta = true;
            matched = true;
        } else if (ascii_ieq(qname, TR_MDNS_SVC_TYPE) &&
                   (qtype == DNS_TYPE_PTR || qtype == DNS_TYPE_ANY)) {
            ans_ptr = true;
            matched = true;
        } else if (ascii_ieq(qname, n.instance_fqdn)) {
            if (qtype == DNS_TYPE_SRV || qtype == DNS_TYPE_ANY) {
                ans_srv = true;
                matched = true;
            }
            if (qtype == DNS_TYPE_TXT || qtype == DNS_TYPE_ANY) {
                ans_txt = true;
                matched = true;
            }
        } else if (n.has_ipv4 && ascii_ieq(qname, n.host_fqdn) &&
                   (qtype == DNS_TYPE_A || qtype == DNS_TYPE_ANY)) {
            ans_a = true;
            matched = true;
        }

        if (matched && (qclass_raw & 0x8000u) != 0) {
            qu_requested = true;
        }
    }

    if (!ans_meta && !ans_ptr && !ans_srv && !ans_txt && !ans_a) return 0;

    bool legacy_unicast = (src_port != 0 && src_port != TR_MDNS_PORT);
    bool unicast = legacy_unicast || qu_requested;
    if (out_unicast) *out_unicast = unicast;

    uint32_t ttl = legacy_unicast ? TR_MDNS_LEGACY_TTL : TR_MDNS_TTL;
    bool add_srv = (ans_ptr || ans_txt) && !ans_srv;
    bool add_txt = (ans_ptr || ans_srv) && !ans_txt;
    bool add_a = n.has_ipv4 && (ans_ptr || ans_srv || ans_txt) && !ans_a;

    uint16_t ancount = (uint16_t)((ans_meta ? 1 : 0) + (ans_ptr ? 1 : 0) +
                                  (ans_srv ? 1 : 0) + (ans_txt ? 1 : 0) + (ans_a ? 1 : 0));
    uint16_t arcount = (uint16_t)((add_srv ? 1 : 0) + (add_txt ? 1 : 0) + (add_a ? 1 : 0));

    dns_writer_t w = {resp, resp_cap, 0, false};
    w_u16(&w, legacy_unicast ? qid : 0);
    w_u16(&w, 0x8400u);
    w_u16(&w, 0);
    w_u16(&w, ancount);
    w_u16(&w, 0);
    w_u16(&w, arcount);

    if (ans_meta) w_rr_ptr(&w, TR_MDNS_META_TYPE, TR_MDNS_SVC_TYPE, ttl);
    if (ans_ptr) w_rr_ptr(&w, TR_MDNS_SVC_TYPE, n.instance_fqdn, ttl);
    if (ans_srv) w_rr_srv(&w, &n, ttl);
    if (ans_txt) w_rr_txt(&w, &n, ttl);
    if (ans_a) w_rr_a(&w, &n, ttl);

    if (add_srv) w_rr_srv(&w, &n, ttl);
    if (add_txt) w_rr_txt(&w, &n, ttl);
    if (add_a) w_rr_a(&w, &n, ttl);

    return w.overflow ? 0 : w.pos;
}

static void mdns_send_multicast(int fd, const uint8_t *pkt, size_t len) {
    if (fd < 0 || !pkt || len == 0) return;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(TR_MDNS_PORT);
    inet_pton(AF_INET, TR_MDNS_ADDR, &dst.sin_addr);
    (void)sendto(fd, pkt, len, 0, (const struct sockaddr *)&dst, sizeof(dst));
}

static int64_t monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void *mdns_thread_main(void *arg) {
    tr_mdns_t *m = (tr_mdns_t *)arg;
    uint8_t pkt[1500];

    size_t ann_len = tr_mdns_build_announce(&m->cfg, TR_MDNS_TTL, pkt, sizeof(pkt));
    if (ann_len > 0) {
        mdns_send_multicast(m->sock_fd, pkt, ann_len);
    }

    int64_t second_ann_at = monotonic_ms() + 1000;
    bool sent_second = false;

    for (;;) {
        int timeout_ms = -1;
        if (!sent_second) {
            int64_t rem = second_ann_at - monotonic_ms();
            if (rem <= 0) {
                if (ann_len > 0) mdns_send_multicast(m->sock_fd, pkt, ann_len);
                sent_second = true;
            } else {
                timeout_ms = (int)rem;
            }
        }

        struct pollfd fds[2];
        fds[0].fd = m->sock_fd;
        fds[0].events = POLLIN;
        fds[0].revents = 0;
        fds[1].fd = m->wake_rd;
        fds[1].events = POLLIN;
        fds[1].revents = 0;

        int rc = poll(fds, 2, timeout_ms);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            break;
        }
        if (rc == 0) {
            continue;
        }
        if (fds[0].revents & POLLIN) {
            uint8_t rx[1500];
            struct sockaddr_in src;
            socklen_t srclen = sizeof(src);
            ssize_t n = recvfrom(m->sock_fd, rx, sizeof(rx), 0,
                                 (struct sockaddr *)&src, &srclen);
            if (n > 0) {
                uint8_t tx[1500];
                bool unicast = false;
                size_t tx_len = tr_mdns_handle_query(&m->cfg, rx, (size_t)n,
                                                     ntohs(src.sin_port),
                                                     tx, sizeof(tx), &unicast);
                if (tx_len > 0) {
                    if (unicast) {
                        (void)sendto(m->sock_fd, tx, tx_len, 0,
                                     (const struct sockaddr *)&src, srclen);
                    } else {
                        mdns_send_multicast(m->sock_fd, tx, tx_len);
                    }
                }
            }
        }
    }

    size_t bye_len = tr_mdns_build_announce(&m->cfg, 0, pkt, sizeof(pkt));
    if (bye_len > 0) {
        mdns_send_multicast(m->sock_fd, pkt, bye_len);
    }
    return NULL;
}

tr_mdns_t *tr_mdns_start(const tr_mdns_config_t *cfg) {
    if (!cfg || cfg->port == 0) return NULL;

    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_UDP);
    if (fd < 0) return NULL;

    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif

    struct sockaddr_in bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = htons(TR_MDNS_PORT);
    bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (const struct sockaddr *)&bind_addr, sizeof(bind_addr)) != 0) {
        close(fd);
        return NULL;
    }

    unsigned char ttl = 255;
    unsigned char loop = 1;
    (void)setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));
    (void)setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop));

    struct ip_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    inet_pton(AF_INET, TR_MDNS_ADDR, &mreq.imr_multiaddr);
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);
    if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) != 0) {
        close(fd);
        return NULL;
    }

    if (cfg->host_ip[0]) {
        struct in_addr if_addr;
        if (inet_pton(AF_INET, cfg->host_ip, &if_addr) == 1) {
            (void)setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &if_addr, sizeof(if_addr));
        }
    }

    int pipes[2] = {-1, -1};
    if (pipe2(pipes, O_NONBLOCK | O_CLOEXEC) != 0) {
        close(fd);
        return NULL;
    }

    tr_mdns_t *m = calloc(1, sizeof(*m));
    if (!m) {
        close(pipes[0]);
        close(pipes[1]);
        close(fd);
        return NULL;
    }
    m->cfg = *cfg;
    m->sock_fd = fd;
    m->wake_rd = pipes[0];
    m->wake_wr = pipes[1];

    if (pthread_create(&m->thread, NULL, mdns_thread_main, m) != 0) {
        close(m->wake_rd);
        close(m->wake_wr);
        close(m->sock_fd);
        free(m);
        return NULL;
    }
    m->thread_started = true;
    return m;
}

void tr_mdns_stop(tr_mdns_t *mdns) {
    if (!mdns) return;
    if (mdns->thread_started) {
        uint8_t b = 1;
        ssize_t ignored = write(mdns->wake_wr, &b, 1);
        (void)ignored;
        pthread_join(mdns->thread, NULL);
        mdns->thread_started = false;
    }
    if (mdns->wake_rd >= 0) close(mdns->wake_rd);
    if (mdns->wake_wr >= 0) close(mdns->wake_wr);
    if (mdns->sock_fd >= 0) close(mdns->sock_fd);
    free(mdns);
}

bool tr_mdns_matches(const tr_mdns_t *mdns, const tr_mdns_config_t *cfg) {
    if (!mdns || !cfg) return false;
    return mdns->cfg.port == cfg->port &&
           strcmp(mdns->cfg.display_name, cfg->display_name) == 0 &&
           strcmp(mdns->cfg.host_key, cfg->host_key) == 0 &&
           strcmp(mdns->cfg.device_id, cfg->device_id) == 0 &&
           strcmp(mdns->cfg.host_ip, cfg->host_ip) == 0 &&
           strcmp(mdns->cfg.scheme, cfg->scheme) == 0 &&
           strcmp(mdns->cfg.url, cfg->url) == 0;
}

static uint16_t rd_u16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t rd_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static bool is_usable_lan_ipv4(const char *ip) {
    if (!ip || !ip[0]) return false;
    struct in_addr a;
    if (inet_pton(AF_INET, ip, &a) != 1) return false;
    uint32_t h = ntohl(a.s_addr);
    uint8_t first = (uint8_t)((h >> 24) & 0xFFu);
    uint8_t second = (uint8_t)((h >> 16) & 0xFFu);
    if (first == 0 || first == 127 || first >= 224) return false;
    if (first == 169 && second == 254) return false;
    if (first == 198 && (second == 18 || second == 19)) return false;
    return true;
}

static bool ends_with_svc_type(const char *fqdn) {
    size_t flen = strlen(fqdn);
    size_t slen = strlen(TR_MDNS_SVC_TYPE);
    if (flen <= slen + 1) return false;
    return fqdn[flen - slen - 1] == '.' && ascii_ieq(fqdn + flen - slen, TR_MDNS_SVC_TYPE);
}

size_t tr_mdns_build_ptr_query(uint8_t *out, size_t out_cap) {
    if (!out || out_cap < 12) return 0;
    dns_writer_t w = {out, out_cap, 0, false};
    w_u16(&w, 0);
    w_u16(&w, 0);
    w_u16(&w, 1);
    w_u16(&w, 0);
    w_u16(&w, 0);
    w_u16(&w, 0);
    w_name(&w, TR_MDNS_SVC_TYPE);
    w_u16(&w, DNS_TYPE_PTR);
    w_u16(&w, DNS_CLASS_IN);
    return w.overflow ? 0 : w.pos;
}

typedef struct {
    char instance_name[192];
    char display_name[128];
    char os[32];
    char device_id[128];
    char txt_host[64];
    char srv_target[192];
    char scheme[16];
    char tailscale_url[256];
    uint16_t srv_port;
    uint16_t txt_port;
    uint32_t ttl;
    bool has_ptr;
    bool has_srv;
    bool has_txt;
} mdns_partial_t;

typedef struct {
    char host[192];
    char ip[64];
} mdns_host_a_t;

static mdns_partial_t *find_or_add_partial(mdns_partial_t *arr, size_t *count, size_t cap,
                                           const char *inst_name) {
    for (size_t i = 0; i < *count; ++i) {
        if (ascii_ieq(arr[i].instance_name, inst_name)) return &arr[i];
    }
    if (*count >= cap) return NULL;
    mdns_partial_t *p = &arr[(*count)++];
    memset(p, 0, sizeof(*p));
    snprintf(p->instance_name, sizeof(p->instance_name), "%s", inst_name);
    p->ttl = TR_MDNS_TTL;
    return p;
}

size_t tr_mdns_parse_response(const uint8_t *pkt, size_t pkt_len,
                              tr_mdns_lan_peer_t *out, size_t max_out) {
    if (!pkt || pkt_len < 12 || !out || max_out == 0) return 0;
    uint16_t flags = rd_u16(pkt + 2);
    if ((flags & 0x8000u) == 0 || (flags & 0x000Fu) != 0) return 0;

    uint16_t qdcount = rd_u16(pkt + 4);
    uint16_t ancount = rd_u16(pkt + 6);
    uint16_t nscount = rd_u16(pkt + 8);
    uint16_t arcount = rd_u16(pkt + 10);

    size_t off = 12;
    for (uint16_t i = 0; i < qdcount; ++i) {
        char ignored[256];
        if (!dns_read_name(pkt, pkt_len, &off, ignored, sizeof(ignored)) || off + 4 > pkt_len) {
            return 0;
        }
        off += 4;
    }

    enum { MAX_PARTIALS = 32, MAX_A_RECS = 32 };
    mdns_partial_t partials[MAX_PARTIALS];
    size_t partial_count = 0;
    mdns_host_a_t a_recs[MAX_A_RECS];
    size_t a_count = 0;

    size_t total_rr = (size_t)ancount + (size_t)nscount + (size_t)arcount;
    for (size_t i = 0; i < total_rr && off < pkt_len; ++i) {
        char rr_name[256];
        if (!dns_read_name(pkt, pkt_len, &off, rr_name, sizeof(rr_name))) break;
        if (off + 10 > pkt_len) break;
        uint16_t rr_type = rd_u16(pkt + off);
        uint16_t rr_class = (uint16_t)(rd_u16(pkt + off + 2) & 0x7FFFu);
        uint32_t rr_ttl = rd_u32(pkt + off + 4);
        uint16_t rdlen = rd_u16(pkt + off + 8);
        off += 10;
        if (off + rdlen > pkt_len) break;
        size_t rdata_start = off;
        size_t rdata_end = off + rdlen;
        off = rdata_end;

        if (rr_class != DNS_CLASS_IN) continue;
        if (i >= ancount && i < (size_t)ancount + (size_t)nscount) continue;

        if (rr_type == DNS_TYPE_PTR && ascii_ieq(rr_name, TR_MDNS_SVC_TYPE)) {
            size_t poff = rdata_start;
            char target[256];
            if (!dns_read_name(pkt, pkt_len, &poff, target, sizeof(target))) continue;
            if (!ends_with_svc_type(target)) continue;
            mdns_partial_t *p = find_or_add_partial(partials, &partial_count, MAX_PARTIALS, target);
            if (!p) continue;
            p->has_ptr = true;
            p->ttl = rr_ttl;
        } else if (rr_type == DNS_TYPE_SRV && ends_with_svc_type(rr_name)) {
            if (rdlen < 7) continue;
            uint16_t port = rd_u16(pkt + rdata_start + 4);
            size_t toff = rdata_start + 6;
            char target[256];
            if (!dns_read_name(pkt, pkt_len, &toff, target, sizeof(target))) continue;
            mdns_partial_t *p = find_or_add_partial(partials, &partial_count, MAX_PARTIALS, rr_name);
            if (!p) continue;
            p->has_srv = true;
            p->srv_port = port;
            snprintf(p->srv_target, sizeof(p->srv_target), "%s", target);
            if (p->ttl == 0 || rr_ttl < p->ttl) p->ttl = rr_ttl;
        } else if (rr_type == DNS_TYPE_TXT && ends_with_svc_type(rr_name)) {
            mdns_partial_t *p = find_or_add_partial(partials, &partial_count, MAX_PARTIALS, rr_name);
            if (!p) continue;
            p->has_txt = true;
            if (!p->has_ptr && !p->has_srv) p->ttl = rr_ttl;
            else if (rr_ttl == 0) p->ttl = 0;

            size_t toff = rdata_start;
            while (toff < rdata_end) {
                uint8_t slen = pkt[toff++];
                if (toff + slen > rdata_end) break;
                char kv[256];
                memcpy(kv, pkt + toff, slen);
                kv[slen] = '\0';
                toff += slen;
                char *eq = strchr(kv, '=');
                if (!eq || eq == kv) continue;
                *eq = '\0';
                const char *k = kv;
                const char *v = eq + 1;
                if (ascii_ieq(k, "name")) {
                    trim_ascii_copy(v, p->display_name, sizeof(p->display_name));
                } else if (ascii_ieq(k, "os")) {
                    trim_ascii_copy(v, p->os, sizeof(p->os));
                } else if (ascii_ieq(k, "id")) {
                    trim_ascii_copy(v, p->device_id, sizeof(p->device_id));
                } else if (ascii_ieq(k, "host")) {
                    trim_ascii_copy(v, p->txt_host, sizeof(p->txt_host));
                } else if (ascii_ieq(k, "scheme")) {
                    trim_ascii_copy(v, p->scheme, sizeof(p->scheme));
                    for (char *c = p->scheme; *c; ++c) *c = (char)tolower((unsigned char)*c);
                } else if (ascii_ieq(k, "url")) {
                    trim_ascii_copy(v, p->tailscale_url, sizeof(p->tailscale_url));
                } else if (ascii_ieq(k, "port")) {
                    char *endp = NULL;
                    unsigned long pv = strtoul(v, &endp, 10);
                    if (endp && endp != v && pv > 0 && pv <= 65535) {
                        p->txt_port = (uint16_t)pv;
                    }
                }
            }
        } else if (rr_type == DNS_TYPE_A && rdlen == 4 && rr_ttl > 0 && a_count < MAX_A_RECS) {
            struct in_addr addr;
            memcpy(&addr.s_addr, pkt + rdata_start, 4);
            char ip_buf[INET_ADDRSTRLEN] = {0};
            if (inet_ntop(AF_INET, &addr, ip_buf, sizeof(ip_buf)) && is_usable_lan_ipv4(ip_buf)) {
                snprintf(a_recs[a_count].host, sizeof(a_recs[a_count].host), "%s", rr_name);
                snprintf(a_recs[a_count].ip, sizeof(a_recs[a_count].ip), "%s", ip_buf);
                a_count++;
            }
        }
    }

    size_t out_count = 0;
    for (size_t i = 0; i < partial_count && out_count < max_out; ++i) {
        const mdns_partial_t *p = &partials[i];
        tr_mdns_lan_peer_t *d = &out[out_count++];
        memset(d, 0, sizeof(*d));
        d->latency_ms = -1;
        d->ttl = p->ttl;
        snprintf(d->instance_name, sizeof(d->instance_name), "%s", p->instance_name);
        if (p->display_name[0]) {
            snprintf(d->display_name, sizeof(d->display_name), "%s", p->display_name);
        } else if (ends_with_svc_type(p->instance_name)) {
            size_t len = strlen(p->instance_name) - strlen(TR_MDNS_SVC_TYPE) - 1;
            if (len >= sizeof(d->display_name)) len = sizeof(d->display_name) - 1;
            memcpy(d->display_name, p->instance_name, len);
            d->display_name[len] = '\0';
        }
        snprintf(d->os, sizeof(d->os), "%s", p->os);
        snprintf(d->device_id, sizeof(d->device_id), "%s", p->device_id);
        snprintf(d->tailscale_url, sizeof(d->tailscale_url), "%s", p->tailscale_url);

        if (p->scheme[0] == '\0' || strcmp(p->scheme, "http") == 0) {
            snprintf(d->scheme, sizeof(d->scheme), "http");
        } else if (strcmp(p->scheme, "https") == 0) {
            snprintf(d->scheme, sizeof(d->scheme), "https");
        }

        if (p->txt_host[0] && is_usable_lan_ipv4(p->txt_host)) {
            snprintf(d->host_ip, sizeof(d->host_ip), "%s", p->txt_host);
        } else if (p->srv_target[0]) {
            for (size_t k = 0; k < a_count; ++k) {
                if (ascii_ieq(a_recs[k].host, p->srv_target)) {
                    snprintf(d->host_ip, sizeof(d->host_ip), "%s", a_recs[k].ip);
                    break;
                }
            }
        }

        bool has_direct_txt = p->txt_host[0] || p->scheme[0] || p->txt_port > 0;
        if (has_direct_txt || p->tailscale_url[0] == '\0') {
            d->port = p->txt_port > 0 ? p->txt_port : p->srv_port;
        }
    }
    return out_count;
}

static int tcp_probe_latency_ms(const char *host, uint16_t port, int timeout_ms) {
    if (!host || !host[0] || port == 0) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) return -1;

    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
    if (fd < 0) return -1;

    int64_t t0 = monotonic_ms();
    int rc = connect(fd, (const struct sockaddr *)&addr, sizeof(addr));
    if (rc == 0) {
        int ms = (int)(monotonic_ms() - t0);
        close(fd);
        return ms > 0 ? ms : 1;
    }
    if (errno != EINPROGRESS) {
        close(fd);
        return -1;
    }

    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLOUT;
    pfd.revents = 0;
    int prc = poll(&pfd, 1, timeout_ms);
    if (prc > 0 && (pfd.revents & POLLOUT) && !(pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
        int so_err = 0;
        socklen_t so_len = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) == 0 && so_err == 0) {
            int ms = (int)(monotonic_ms() - t0);
            close(fd);
            return ms > 0 ? ms : 1;
        }
    }
    close(fd);
    return -1;
}

size_t tr_mdns_discover_lan_peers(const char *self_device_id,
                                  uint16_t self_direct_port,
                                  int wait_ms,
                                  tr_mdns_lan_peer_t *out,
                                  size_t max_out) {
    if (!out || max_out == 0) return 0;
    if (wait_ms <= 0) wait_ms = 350;

    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_UDP);
    if (fd < 0) return 0;

    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif

    struct sockaddr_in bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = htons(0);
    bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (const struct sockaddr *)&bind_addr, sizeof(bind_addr)) != 0) {
        close(fd);
        return 0;
    }

    uint8_t qbuf[256];
    size_t qlen = tr_mdns_build_ptr_query(qbuf, sizeof(qbuf));
    if (qlen > 0) {
        mdns_send_multicast(fd, qbuf, qlen);
    }

    tr_mdns_lan_peer_t *candidates = calloc(max_out, sizeof(*candidates));
    if (!candidates) {
        close(fd);
        return 0;
    }
    size_t cand_count = 0;

    int64_t deadline = monotonic_ms() + wait_ms;
    for (;;) {
        int64_t rem = deadline - monotonic_ms();
        if (rem <= 0) break;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, (int)rem);
        if (prc <= 0) {
            if (prc < 0 && errno == EINTR) continue;
            break;
        }
        if (!(pfd.revents & POLLIN)) continue;

        uint8_t rx[2048];
        struct sockaddr_in src;
        socklen_t srclen = sizeof(src);
        ssize_t n = recvfrom(fd, rx, sizeof(rx), 0, (struct sockaddr *)&src, &srclen);
        if (n < 12) continue;

        tr_mdns_lan_peer_t parsed[16];
        size_t pn = tr_mdns_parse_response(rx, (size_t)n, parsed, 16);
        for (size_t i = 0; i < pn; ++i) {
            const tr_mdns_lan_peer_t *rec = &parsed[i];
            if (rec->ttl == 0 || rec->port == 0 || !is_usable_lan_ipv4(rec->host_ip)) continue;
            if (rec->scheme[0] == '\0') continue;
            if (self_device_id && self_device_id[0] && rec->device_id[0] &&
                ascii_ieq(self_device_id, rec->device_id)) {
                continue;
            }
            (void)self_direct_port;

            bool dup = false;
            for (size_t j = 0; j < cand_count; ++j) {
                if ((rec->device_id[0] && candidates[j].device_id[0] &&
                     ascii_ieq(rec->device_id, candidates[j].device_id)) ||
                    (strcmp(rec->host_ip, candidates[j].host_ip) == 0 &&
                     rec->port == candidates[j].port)) {
                    dup = true;
                    break;
                }
            }
            if (!dup && cand_count < max_out) {
                candidates[cand_count++] = *rec;
            }
        }
    }
    close(fd);

    size_t out_count = 0;
    for (size_t i = 0; i < cand_count && out_count < max_out; ++i) {
        int ms = tcp_probe_latency_ms(candidates[i].host_ip, candidates[i].port, 800);
        if (ms > 0) {
            candidates[i].latency_ms = ms;
            out[out_count++] = candidates[i];
        }
    }
    free(candidates);
    return out_count;
}
