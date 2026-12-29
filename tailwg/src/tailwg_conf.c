#include "tailwg.h"
#include "tailwg_platform.h"
#include "tailwg_crypto.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void set_err(char *err, size_t err_cap, const char *fmt, ...)
{
    if (!err || err_cap == 0) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, err_cap, fmt, ap);
    va_end(ap);
}

static char *trim_inplace(char *s)
{
    while (*s && isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
    return s;
}

static int parse_uint_strict(const char *s, unsigned long max_val, unsigned long *out)
{
    if (!s || !*s) return -1;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return -1;
    }
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 10);
    if (!end || *end != '\0' || v > max_val) return -1;
    *out = v;
    return 0;
}

int tailwg_parse_ipv4(const char *s, uint32_t *ip_be)
{
    if (!s || !ip_be) return -1;
    unsigned oct[4];
    int n = 0;
    const char *p = s;
    for (int i = 0; i < 4; i++) {
        if (*p < '0' || *p > '9') return -1;
        unsigned val = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            val = val * 10u + (unsigned)(*p - '0');
            if (val > 255u || ++digits > 3) return -1;
            p++;
        }
        oct[i] = val;
        if (i < 3) {
            if (*p != '.') return -1;
            p++;
        }
    }
    if (*p != '\0') return -1;
    (void)n;
    uint32_t host = (oct[0] << 24) | (oct[1] << 16) | (oct[2] << 8) | oct[3];
    *ip_be = htonl(host);
    return 0;
}

void tailwg_format_ipv4(uint32_t ip_be, char out[16])
{
    uint32_t h = ntohl(ip_be);
    snprintf(out, 16, "%u.%u.%u.%u",
             (unsigned)((h >> 24) & 0xFFu),
             (unsigned)((h >> 16) & 0xFFu),
             (unsigned)((h >> 8) & 0xFFu),
             (unsigned)(h & 0xFFu));
}

int tailwg_parse_cidr(const char *s, tailwg_cidr_t *out)
{
    if (!s || !out) return -1;
    char buf[64];
    size_t len = strlen(s);
    if (len == 0 || len >= sizeof(buf)) return -1;
    memcpy(buf, s, len + 1);
    char *trimmed = trim_inplace(buf);
    char *slash = strchr(trimmed, '/');
    unsigned long prefix = 32;
    if (slash) {
        *slash = '\0';
        if (parse_uint_strict(slash + 1, 32, &prefix) != 0) return -1;
    }
    uint32_t ip_be = 0;
    if (tailwg_parse_ipv4(trimmed, &ip_be) != 0) return -1;
    uint32_t mask = (prefix == 0) ? 0u : (0xFFFFFFFFu << (32u - prefix));
    out->ip_be = htonl(ntohl(ip_be) & mask);
    out->prefix_len = (uint8_t)prefix;
    return 0;
}

int tailwg_parse_endpoint_literal(const char *s, char *host_out, size_t host_cap, uint16_t *port_out)
{
    if (!s || !host_out || host_cap == 0 || !port_out) return -1;
    char buf[192];
    size_t len = strlen(s);
    if (len == 0 || len >= sizeof(buf)) return -1;
    memcpy(buf, s, len + 1);
    char *t = trim_inplace(buf);
    if (!*t) return -1;

    char *colon = strrchr(t, ':');
    if (!colon || colon == t || *(colon + 1) == '\0') return -1;
    *colon = '\0';
    char *host = trim_inplace(t);
    /* Reject IPv6 bracketed endpoints for now in IPv4-only core */
    if (!*host || strchr(host, '[') || strchr(host, ']')) return -1;
    if (strlen(host) >= host_cap) return -1;

    unsigned long port = 0;
    if (parse_uint_strict(colon + 1, 65535, &port) != 0 || port == 0) return -1;
    memcpy(host_out, host, strlen(host) + 1);
    *port_out = (uint16_t)port;
    return 0;
}

int tailwg_parse_conf(const char *text, tailwg_config_t *out, char *err, size_t err_cap)
{
    if (!text || !out) {
        set_err(err, err_cap, "Invalid WireGuard config input");
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->listen_port = TAILWG_DEFAULT_PORT;
    out->mtu = TAILWG_DEFAULT_MTU;
    out->enable_relay_forwarding = 1;

    int section = 0; /* 0 = none, 1 = [Interface], 2 = [Peer] */
    int has_priv = 0;
    int has_addr = 0;
    int peer_idx = -1;
    int peer_has_pub = 0;
    char pending_name[64];
    pending_name[0] = '\0';

    const char *p = text;
    int line_no = 0;
    while (*p) {
        line_no++;
        const char *eol = p;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        size_t line_len = (size_t)(eol - p);
        char line[512];
        if (line_len >= sizeof(line)) {
            set_err(err, err_cap, "Line %d is too long", line_no);
            tailwg_zeroize(out, sizeof(*out));
            return -1;
        }
        memcpy(line, p, line_len);
        line[line_len] = '\0';

        p = eol;
        if (*p == '\r') p++;
        if (*p == '\n') p++;

        char *t = trim_inplace(line);
        if (!*t) continue;
        if (*t == '#') {
            char *cmt = trim_inplace(t + 1);
            if (tailwg_strnicmp(cmt, "Name", 4) == 0) {
                char *eq = strchr(cmt + 4, '=');
                if (eq) {
                    char *val = trim_inplace(eq + 1);
                    if (section == 2 && peer_idx >= 0 && !out->peers[peer_idx].name[0]) {
                        snprintf(out->peers[peer_idx].name, sizeof(out->peers[peer_idx].name), "%s", val);
                    } else {
                        snprintf(pending_name, sizeof(pending_name), "%s", val);
                    }
                }
            }
            continue;
        }
        /* Strip trailing inline comment */
        char *hash = strchr(t, '#');
        if (hash) {
            *hash = '\0';
            t = trim_inplace(t);
        }
        if (*t == '[') {
            if (tailwg_stricmp(t, "[Interface]") == 0) {
                section = 1;
                continue;
            }
            if (tailwg_stricmp(t, "[Peer]") == 0) {
                if (peer_idx >= 0 && !peer_has_pub) {
                    set_err(err, err_cap, "Peer section missing PublicKey before line %d", line_no);
                    tailwg_zeroize(out, sizeof(*out));
                    return -1;
                }
                if (out->peer_count >= TAILWG_MAX_PEERS) {
                    set_err(err, err_cap, "Too many peers (max %u)", (unsigned)TAILWG_MAX_PEERS);
                    tailwg_zeroize(out, sizeof(*out));
                    return -1;
                }
                section = 2;
                peer_idx = (int)out->peer_count++;
                peer_has_pub = 0;
                if (pending_name[0]) {
                    snprintf(out->peers[peer_idx].name, sizeof(out->peers[peer_idx].name), "%s", pending_name);
                    pending_name[0] = '\0';
                }
                continue;
            }
            set_err(err, err_cap, "Unknown section '%s' on line %d", t, line_no);
            tailwg_zeroize(out, sizeof(*out));
            return -1;
        }

        char *eq = strchr(t, '=');
        if (!eq) {
            set_err(err, err_cap, "Expected key = value on line %d", line_no);
            tailwg_zeroize(out, sizeof(*out));
            return -1;
        }
        *eq = '\0';
        char *k = trim_inplace(t);
        char *v = trim_inplace(eq + 1);

        if (section == 1) {
            if (tailwg_stricmp(k, "PrivateKey") == 0) {
                if (tailwg_key_from_base64(v, out->private_key) != 0) {
                    set_err(err, err_cap, "Invalid PrivateKey on line %d", line_no);
                    tailwg_zeroize(out, sizeof(*out));
                    return -1;
                }
                tailwg_x25519_clamp(out->private_key);
                has_priv = 1;
            } else if (tailwg_stricmp(k, "Address") == 0) {
                /* Take the first IPv4 address (ignore optional IPv6 entries) */
                char copy[256];
                snprintf(copy, sizeof(copy), "%s", v);
                char *tok = copy;
                int found_v4 = 0;
                while (tok && *tok) {
                    char *comma = strchr(tok, ',');
                    if (comma) *comma = '\0';
                    char *item = trim_inplace(tok);
                    if (*item && !strchr(item, ':')) {
                        char *slash = strchr(item, '/');
                        unsigned long prefix = 24;
                        if (slash) {
                            *slash = '\0';
                            if (parse_uint_strict(slash + 1, 32, &prefix) != 0) {
                                set_err(err, err_cap, "Invalid Address prefix on line %d", line_no);
                                tailwg_zeroize(out, sizeof(*out));
                                return -1;
                            }
                        }
                        if (tailwg_parse_ipv4(item, &out->local_ip_be) != 0) {
                            set_err(err, err_cap, "Invalid IPv4 Address on line %d", line_no);
                            tailwg_zeroize(out, sizeof(*out));
                            return -1;
                        }
                        out->local_prefix_len = (uint8_t)prefix;
                        has_addr = 1;
                        found_v4 = 1;
                        break;
                    }
                    tok = comma ? comma + 1 : NULL;
                }
                if (!found_v4) {
                    set_err(err, err_cap, "Address on line %d must contain an IPv4 address", line_no);
                    tailwg_zeroize(out, sizeof(*out));
                    return -1;
                }
            } else if (tailwg_stricmp(k, "ListenPort") == 0) {
                unsigned long port = 0;
                if (parse_uint_strict(v, 65535, &port) != 0) {
                    set_err(err, err_cap, "Invalid ListenPort on line %d", line_no);
                    tailwg_zeroize(out, sizeof(*out));
                    return -1;
                }
                out->listen_port = (uint16_t)port;
            } else if (tailwg_stricmp(k, "MTU") == 0) {
                unsigned long mtu = 0;
                if (parse_uint_strict(v, 1500, &mtu) != 0 || mtu < 576) {
                    set_err(err, err_cap, "Invalid MTU on line %d (expected 576..1500)", line_no);
                    tailwg_zeroize(out, sizeof(*out));
                    return -1;
                }
                out->mtu = (uint16_t)mtu;
            } else if (tailwg_stricmp(k, "DNS") == 0 ||
                       tailwg_stricmp(k, "Table") == 0 ||
                       tailwg_stricmp(k, "PreUp") == 0 ||
                       tailwg_stricmp(k, "PostUp") == 0 ||
                       tailwg_stricmp(k, "PreDown") == 0 ||
                       tailwg_stricmp(k, "PostDown") == 0 ||
                       tailwg_stricmp(k, "SaveConfig") == 0) {
                /* Safely ignored: app-only userspace mode never modifies OS routing/DNS */
            } else {
                set_err(err, err_cap, "Unknown [Interface] key '%s' on line %d", k, line_no);
                tailwg_zeroize(out, sizeof(*out));
                return -1;
            }
        } else if (section == 2 && peer_idx >= 0) {
            tailwg_peer_config_t *peer = &out->peers[peer_idx];
            if (tailwg_stricmp(k, "PublicKey") == 0) {
                if (tailwg_key_from_base64(v, peer->public_key) != 0) {
                    set_err(err, err_cap, "Invalid Peer PublicKey on line %d", line_no);
                    tailwg_zeroize(out, sizeof(*out));
                    return -1;
                }
                peer_has_pub = 1;
            } else if (tailwg_stricmp(k, "PresharedKey") == 0) {
                if (tailwg_key_from_base64(v, peer->preshared_key) != 0) {
                    set_err(err, err_cap, "Invalid PresharedKey on line %d", line_no);
                    tailwg_zeroize(out, sizeof(*out));
                    return -1;
                }
                peer->has_psk = 1;
            } else if (tailwg_stricmp(k, "Endpoint") == 0) {
                if (tailwg_parse_endpoint_literal(v, peer->endpoint_host, sizeof(peer->endpoint_host), &peer->endpoint_port) != 0) {
                    set_err(err, err_cap, "Invalid Endpoint on line %d", line_no);
                    tailwg_zeroize(out, sizeof(*out));
                    return -1;
                }
            } else if (tailwg_stricmp(k, "AllowedIPs") == 0) {
                char copy[512];
                snprintf(copy, sizeof(copy), "%s", v);
                char *tok = copy;
                while (tok && *tok) {
                    char *comma = strchr(tok, ',');
                    if (comma) *comma = '\0';
                    char *item = trim_inplace(tok);
                    if (*item && !strchr(item, ':')) {
                        if (peer->allowed_ip_count >= TAILWG_MAX_ALLOWED_IPS) {
                            set_err(err, err_cap, "Too many AllowedIPs on line %d", line_no);
                            tailwg_zeroize(out, sizeof(*out));
                            return -1;
                        }
                        if (tailwg_parse_cidr(item, &peer->allowed_ips[peer->allowed_ip_count]) != 0) {
                            set_err(err, err_cap, "Invalid AllowedIPs entry '%s' on line %d", item, line_no);
                            tailwg_zeroize(out, sizeof(*out));
                            return -1;
                        }
                        peer->allowed_ip_count++;
                    }
                    tok = comma ? comma + 1 : NULL;
                }
            } else if (tailwg_stricmp(k, "PersistentKeepalive") == 0) {
                unsigned long ka = 0;
                if (tailwg_stricmp(v, "off") == 0) {
                    ka = 0;
                } else if (parse_uint_strict(v, 65535, &ka) != 0) {
                    set_err(err, err_cap, "Invalid PersistentKeepalive on line %d", line_no);
                    tailwg_zeroize(out, sizeof(*out));
                    return -1;
                }
                peer->persistent_keepalive_sec = (uint16_t)ka;
            } else {
                set_err(err, err_cap, "Unknown [Peer] key '%s' on line %d", k, line_no);
                tailwg_zeroize(out, sizeof(*out));
                return -1;
            }
        } else {
            set_err(err, err_cap, "Key '%s' outside section on line %d", k, line_no);
            tailwg_zeroize(out, sizeof(*out));
            return -1;
        }
    }

    if (peer_idx >= 0 && !peer_has_pub) {
        set_err(err, err_cap, "Last [Peer] section is missing PublicKey");
        tailwg_zeroize(out, sizeof(*out));
        return -1;
    }
    if (!has_priv) {
        set_err(err, err_cap, "Missing [Interface] PrivateKey");
        tailwg_zeroize(out, sizeof(*out));
        return -1;
    }
    if (!has_addr) {
        set_err(err, err_cap, "Missing [Interface] Address");
        tailwg_zeroize(out, sizeof(*out));
        return -1;
    }
    return 0;
}

static int fmt_append(char *out, size_t out_cap, size_t *pos, const char *fmt, ...)
{
    if (*pos >= out_cap) return -1;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(out + *pos, out_cap - *pos, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= out_cap - *pos) return -1;
    *pos += (size_t)n;
    return 0;
}

int tailwg_format_conf(const tailwg_config_t *cfg, int include_private_key, char *out, size_t out_cap)
{
    if (!cfg || !out || out_cap == 0) return -1;
    size_t pos = 0;
    char ip_str[16];
    tailwg_format_ipv4(cfg->local_ip_be, ip_str);
    if (fmt_append(out, out_cap, &pos, "[Interface]\n") != 0) return -1;
    if (include_private_key) {
        char priv_b64[TAILWG_B64_KEY_LEN];
        tailwg_key_to_base64(cfg->private_key, priv_b64);
        int rc = fmt_append(out, out_cap, &pos, "PrivateKey = %s\n", priv_b64);
        tailwg_zeroize(priv_b64, sizeof(priv_b64));
        if (rc != 0) return -1;
    } else {
        uint8_t pub[TAILWG_KEY_LEN];
        char pub_b64[TAILWG_B64_KEY_LEN];
        tailwg_public_from_private(cfg->private_key, pub);
        tailwg_key_to_base64(pub, pub_b64);
        if (fmt_append(out, out_cap, &pos, "# PublicKey = %s\n", pub_b64) != 0) return -1;
    }
    if (fmt_append(out, out_cap, &pos, "Address = %s/%u\nListenPort = %u\nMTU = %u\n",
                   ip_str,
                   (unsigned)(cfg->local_prefix_len ? cfg->local_prefix_len : 24),
                   (unsigned)(cfg->listen_port ? cfg->listen_port : TAILWG_DEFAULT_PORT),
                   (unsigned)(cfg->mtu ? cfg->mtu : TAILWG_DEFAULT_MTU)) != 0) {
        return -1;
    }

    for (size_t i = 0; i < cfg->peer_count; i++) {
        const tailwg_peer_config_t *peer = &cfg->peers[i];
        char pub_b64[TAILWG_B64_KEY_LEN];
        tailwg_key_to_base64(peer->public_key, pub_b64);
        if (fmt_append(out, out_cap, &pos, "\n[Peer]\n") != 0) return -1;
        if (peer->name[0]) {
            if (fmt_append(out, out_cap, &pos, "# Name = %s\n", peer->name) != 0) return -1;
        }
        if (fmt_append(out, out_cap, &pos, "PublicKey = %s\n", pub_b64) != 0) return -1;
        if (peer->has_psk && include_private_key) {
            char psk_b64[TAILWG_B64_KEY_LEN];
            tailwg_key_to_base64(peer->preshared_key, psk_b64);
            int rc = fmt_append(out, out_cap, &pos, "PresharedKey = %s\n", psk_b64);
            tailwg_zeroize(psk_b64, sizeof(psk_b64));
            if (rc != 0) return -1;
        }
        if (peer->allowed_ip_count > 0) {
            if (fmt_append(out, out_cap, &pos, "AllowedIPs = ") != 0) return -1;
            for (size_t j = 0; j < peer->allowed_ip_count; j++) {
                char cidr_ip[16];
                tailwg_format_ipv4(peer->allowed_ips[j].ip_be, cidr_ip);
                if (fmt_append(out, out_cap, &pos, "%s%s/%u",
                               j > 0 ? ", " : "",
                               cidr_ip,
                               (unsigned)peer->allowed_ips[j].prefix_len) != 0) {
                    return -1;
                }
            }
            if (fmt_append(out, out_cap, &pos, "\n") != 0) return -1;
        }
        if (peer->endpoint_host[0] && peer->endpoint_port > 0) {
            if (fmt_append(out, out_cap, &pos, "Endpoint = %s:%u\n",
                           peer->endpoint_host, (unsigned)peer->endpoint_port) != 0) {
                return -1;
            }
        }
        if (peer->persistent_keepalive_sec > 0) {
            if (fmt_append(out, out_cap, &pos, "PersistentKeepalive = %u\n",
                           (unsigned)peer->persistent_keepalive_sec) != 0) {
                return -1;
            }
        }
    }
    return 0;
}
