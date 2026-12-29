#ifndef TAILWG_H
#define TAILWG_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TAILWG_KEY_LEN 32u
#define TAILWG_B64_KEY_LEN 45u
#define TAILWG_MAX_PEERS 64u
#define TAILWG_MAX_ALLOWED_IPS 16u
#define TAILWG_DEFAULT_MTU 1380u
#define TAILWG_DEFAULT_PORT 51820u
#define TAILWG_DEFAULT_HTTP_PORT 7444u

#define TAILWG_TCP_EVT_CONNECTED 0x01u
#define TAILWG_TCP_EVT_READABLE  0x02u
#define TAILWG_TCP_EVT_WRITABLE  0x04u
#define TAILWG_TCP_EVT_CLOSED    0x08u
#define TAILWG_TCP_EVT_ERROR     0x10u

/* --- Crypto & Key Management --- */

int tailwg_random_bytes(uint8_t *out, size_t len);
void tailwg_zeroize(void *buf, size_t len);
int tailwg_const_eq(const uint8_t *a, const uint8_t *b, size_t len);

int tailwg_generate_keypair(uint8_t priv[TAILWG_KEY_LEN], uint8_t pub[TAILWG_KEY_LEN]);
int tailwg_public_from_private(const uint8_t priv[TAILWG_KEY_LEN], uint8_t pub[TAILWG_KEY_LEN]);
int tailwg_key_to_base64(const uint8_t key[TAILWG_KEY_LEN], char out[TAILWG_B64_KEY_LEN]);
int tailwg_key_from_base64(const char *b64, uint8_t key[TAILWG_KEY_LEN]);

/* --- Addressing & Standard WireGuard .conf --- */

typedef struct tailwg_cidr_s {
    uint32_t ip_be; /* network byte order */
    uint8_t prefix_len;
} tailwg_cidr_t;

typedef struct tailwg_endpoint_s {
    uint32_t ip_be; /* network byte order */
    uint16_t port;  /* host byte order */
    int valid;
} tailwg_endpoint_t;

typedef struct tailwg_peer_config_s {
    char name[64];
    uint8_t public_key[TAILWG_KEY_LEN];
    uint8_t preshared_key[TAILWG_KEY_LEN];
    int has_psk;
    char endpoint_host[128];
    uint16_t endpoint_port;
    tailwg_cidr_t allowed_ips[TAILWG_MAX_ALLOWED_IPS];
    size_t allowed_ip_count;
    uint16_t persistent_keepalive_sec;
} tailwg_peer_config_t;

typedef struct tailwg_config_s {
    uint8_t private_key[TAILWG_KEY_LEN];
    uint32_t local_ip_be; /* network byte order */
    uint8_t local_prefix_len;
    uint16_t listen_port;
    uint16_t mtu;
    int enable_relay_forwarding; /* 1 = forward non-local inner IPv4 between peers */
    tailwg_peer_config_t peers[TAILWG_MAX_PEERS];
    size_t peer_count;
} tailwg_config_t;

int tailwg_parse_ipv4(const char *s, uint32_t *ip_be);
void tailwg_format_ipv4(uint32_t ip_be, char out[16]);
int tailwg_parse_cidr(const char *s, tailwg_cidr_t *out);
int tailwg_parse_endpoint_literal(const char *s, char *host_out, size_t host_cap, uint16_t *port_out);
int tailwg_parse_conf(const char *text, tailwg_config_t *out, char *err, size_t err_cap);
int tailwg_format_conf(const tailwg_config_t *cfg, int include_private_key, char *out, size_t out_cap);

/* --- WireGuard Protocol Engine (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s) --- */

typedef struct tailwg_engine_s tailwg_engine_t;

typedef struct tailwg_peer_status_s {
    int has_session;
    uint64_t last_handshake_ms;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    tailwg_endpoint_t active_endpoint;
} tailwg_peer_status_t;

typedef struct tailwg_engine_callbacks_s {
    void *user_data;
    void (*on_send_udp)(void *ud, const tailwg_endpoint_t *dst, const uint8_t *data, size_t len);
    void (*on_recv_ip)(void *ud, int peer_index, const uint8_t *ip_pkt, size_t len);
} tailwg_engine_callbacks_t;

tailwg_engine_t *tailwg_engine_create(const tailwg_config_t *cfg, const tailwg_engine_callbacks_t *cbs);
void tailwg_engine_destroy(tailwg_engine_t *eng);
void tailwg_engine_set_peer_endpoint(tailwg_engine_t *eng, int peer_idx, const tailwg_endpoint_t *ep);
int tailwg_engine_receive_udp(tailwg_engine_t *eng,
                              const uint8_t *pkt,
                              size_t len,
                              const tailwg_endpoint_t *src,
                              uint64_t now_ms);
int tailwg_engine_send_ip(tailwg_engine_t *eng, const uint8_t *ip_pkt, size_t len, uint64_t now_ms);
void tailwg_engine_tick(tailwg_engine_t *eng, uint64_t now_ms);
int tailwg_engine_get_peer_status(const tailwg_engine_t *eng, int peer_idx, tailwg_peer_status_t *out);
void tailwg_engine_get_public_key(const tailwg_engine_t *eng, uint8_t pub[TAILWG_KEY_LEN]);
int tailwg_engine_get_peer_public_key(const tailwg_engine_t *eng, int peer_idx, uint8_t pub[TAILWG_KEY_LEN]);

/* --- Userspace IPv4 + ICMP + UDP + TCP Stack --- */

typedef struct tailwg_net_s tailwg_net_t;

typedef struct tailwg_net_callbacks_s {
    void *user_data;
    void (*on_send_ip)(void *ud, const uint8_t *ip_pkt, size_t len, uint64_t now_ms);
    void (*on_udp_recv)(void *ud,
                        uint32_t src_ip_be,
                        uint16_t src_port,
                        uint16_t dst_port,
                        const uint8_t *data,
                        size_t len);
    void (*on_tcp_accept)(void *ud,
                          int conn_id,
                          uint32_t remote_ip_be,
                          uint16_t remote_port,
                          uint16_t local_port);
    void (*on_tcp_event)(void *ud, int conn_id, uint32_t events);
} tailwg_net_callbacks_t;

tailwg_net_t *tailwg_net_create(uint32_t local_ip_be, uint16_t mtu, const tailwg_net_callbacks_t *cbs);
void tailwg_net_destroy(tailwg_net_t *net);
void tailwg_net_input_ip(tailwg_net_t *net, const uint8_t *ip_pkt, size_t len, uint64_t now_ms);
void tailwg_net_tick(tailwg_net_t *net, uint64_t now_ms);

int tailwg_net_send_udp(tailwg_net_t *net,
                        uint16_t src_port,
                        uint32_t dst_ip_be,
                        uint16_t dst_port,
                        const uint8_t *data,
                        size_t len,
                        uint64_t now_ms);

int tailwg_net_tcp_listen(tailwg_net_t *net, uint16_t local_port);
int tailwg_net_tcp_connect(tailwg_net_t *net, uint32_t dst_ip_be, uint16_t dst_port, uint64_t now_ms);
int tailwg_net_tcp_send(tailwg_net_t *net, int conn_id, const uint8_t *data, size_t len, uint64_t now_ms);
int tailwg_net_tcp_recv(tailwg_net_t *net, int conn_id, uint8_t *buf, size_t cap, uint64_t now_ms);
int tailwg_net_tcp_close(tailwg_net_t *net, int conn_id, uint64_t now_ms);
int tailwg_net_tcp_abort(tailwg_net_t *net, int conn_id, uint64_t now_ms);
int tailwg_net_tcp_remote(const tailwg_net_t *net, int conn_id, uint32_t *ip_be, uint16_t *port);
int tailwg_net_tcp_is_writable(const tailwg_net_t *net, int conn_id);
int tailwg_net_tcp_is_readable(const tailwg_net_t *net, int conn_id);

#ifdef __cplusplus
}
#endif

#endif /* TAILWG_H */
