#ifndef TR_MDNS_H
#define TR_MDNS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    char display_name[128];
    char device_id[128];
    char host_key[44];
    char host_ip[64];
    uint16_t port;
    char scheme[16];
    char url[256];
} tr_mdns_config_t;

typedef struct tr_mdns tr_mdns_t;

tr_mdns_t *tr_mdns_start(const tr_mdns_config_t *cfg);
void tr_mdns_stop(tr_mdns_t *mdns);
bool tr_mdns_matches(const tr_mdns_t *mdns, const tr_mdns_config_t *cfg);

size_t tr_mdns_build_announce(const tr_mdns_config_t *cfg, uint32_t ttl,
                              uint8_t *out, size_t out_cap);

size_t tr_mdns_handle_query(const tr_mdns_config_t *cfg,
                            const uint8_t *query, size_t query_len,
                            uint16_t src_port,
                            uint8_t *resp, size_t resp_cap,
                            bool *out_unicast);

typedef struct {
    char instance_name[192];
    char display_name[128];
    char os[32];
    char device_id[128];
    char host_ip[64];
    uint16_t port;
    char scheme[16];
    char tailscale_url[256];
    uint32_t ttl;
    int latency_ms; /* < 0 if unprobed */
} tr_mdns_lan_peer_t;

size_t tr_mdns_build_ptr_query(uint8_t *out, size_t out_cap);

size_t tr_mdns_parse_response(const uint8_t *pkt, size_t pkt_len,
                              tr_mdns_lan_peer_t *out, size_t max_out);

size_t tr_mdns_discover_lan_peers(const char *self_device_id,
                                  uint16_t self_direct_port,
                                  int wait_ms,
                                  tr_mdns_lan_peer_t *out,
                                  size_t max_out);

#endif
