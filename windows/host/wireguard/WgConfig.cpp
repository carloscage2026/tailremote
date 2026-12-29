#include "WgConfig.h"
#include "SettingsStore.h"
#include <algorithm>
#include <charconv>
#include <cstdio>
#include <cstring>

namespace tv::wg {
namespace {

std::string trimCopy(std::string_view s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string_view::npos) return {};
    size_t b = s.find_last_not_of(" \t\r\n");
    return std::string(s.substr(a, b - a + 1));
}

bool parseU16(std::string_view s, uint16_t& out) {
    if (s.empty()) return false;
    int v = 0;
    auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || end != s.data() + s.size() || v < 0 || v > 65535) return false;
    out = static_cast<uint16_t>(v);
    return true;
}

bool splitAddressCidr(std::string_view addr, std::string& ipOut, uint8_t& prefixOut) {
    std::string t = trimCopy(addr);
    if (t.empty()) return false;
    size_t slash = t.find('/');
    std::string ipPart = (slash == std::string::npos) ? t : t.substr(0, slash);
    uint8_t prefix = 24;
    if (slash != std::string::npos) {
        uint16_t p = 0;
        if (!parseU16(std::string_view(t).substr(slash + 1), p) || p > 32) return false;
        prefix = static_cast<uint8_t>(p);
    }
    uint32_t ipBe = 0;
    if (tailwg_parse_ipv4(ipPart.c_str(), &ipBe) != 0) return false;
    ipOut = std::move(ipPart);
    prefixOut = prefix;
    return true;
}

} // namespace

std::string WgConfig::localIp() const {
    std::string ip;
    uint8_t prefix = 24;
    if (splitAddressCidr(address, ip, prefix)) return ip;
    return {};
}

uint8_t WgConfig::localPrefixLen() const {
    std::string ip;
    uint8_t prefix = 24;
    if (splitAddressCidr(address, ip, prefix)) return prefix;
    return 24;
}

bool isValidWgPort(int port) {
    return port >= 1024 && port <= 65535;
}

std::string derivePublicKey(std::string_view privateKeyB64) {
    std::string privStr = trimCopy(privateKeyB64);
    uint8_t priv[TAILWG_KEY_LEN]{};
    if (tailwg_key_from_base64(privStr.c_str(), priv) != 0) return {};
    uint8_t pub[TAILWG_KEY_LEN]{};
    tailwg_public_from_private(priv, pub);
    tailwg_zeroize(priv, sizeof(priv));
    char pubB64[TAILWG_B64_KEY_LEN]{};
    tailwg_key_to_base64(pub, pubB64);
    return std::string(pubB64);
}

bool ensureWgKeys(WgConfig& cfg, std::string* err) {
    if (cfg.privateKey.empty()) {
        uint8_t priv[TAILWG_KEY_LEN]{};
        uint8_t pub[TAILWG_KEY_LEN]{};
        if (tailwg_generate_keypair(priv, pub) != 0) {
            if (err) *err = "Failed to generate WireGuard keypair";
            return false;
        }
        char privB64[TAILWG_B64_KEY_LEN]{};
        char pubB64[TAILWG_B64_KEY_LEN]{};
        tailwg_key_to_base64(priv, privB64);
        tailwg_key_to_base64(pub, pubB64);
        tailwg_zeroize(priv, sizeof(priv));
        cfg.privateKey = privB64;
        cfg.publicKey = pubB64;
        tailwg_zeroize(privB64, sizeof(privB64));
    } else if (cfg.publicKey.empty()) {
        cfg.publicKey = derivePublicKey(cfg.privateKey);
        if (cfg.publicKey.empty()) {
            if (err) *err = "Invalid WireGuard PrivateKey";
            return false;
        }
    }
    if (cfg.address.empty() || cfg.localIp().empty()) {
        cfg.address = "10.77.0.1/24";
    }
    if (cfg.listenPort == 0) cfg.listenPort = WgConfig::kDefaultListenPort;
    if (cfg.httpPort == 0) cfg.httpPort = WgConfig::kDefaultHttpPort;
    if (cfg.mtu < 576 || cfg.mtu > 1500) cfg.mtu = WgConfig::kDefaultMtu;
    return true;
}

WgConfig parseWgConfig(JsonVal root) {
    WgConfig cfg;
    auto sub = root["wireguard"];
    if (!sub.isObject()) return cfg;
    cfg.enabled = sub.boolean("enabled", false);
    cfg.privateKey = sub.str("privateKey");
    if (!cfg.privateKey.empty()) {
        cfg.publicKey = derivePublicKey(cfg.privateKey);
    }
    std::string addr = sub.str("address");
    if (!addr.empty()) cfg.address = std::move(addr);
    int lp = sub.i32("listenPort", int(WgConfig::kDefaultListenPort));
    cfg.listenPort = (lp >= 0 && lp <= 65535) ? static_cast<uint16_t>(lp) : WgConfig::kDefaultListenPort;
    int hp = sub.i32("httpPort", int(WgConfig::kDefaultHttpPort));
    cfg.httpPort = (hp >= 1024 && hp <= 65535) ? static_cast<uint16_t>(hp) : WgConfig::kDefaultHttpPort;
    int mtu = sub.i32("mtu", int(WgConfig::kDefaultMtu));
    cfg.mtu = (mtu >= 576 && mtu <= 1500) ? static_cast<uint16_t>(mtu) : WgConfig::kDefaultMtu;
    cfg.enableRelayForwarding = sub.boolean("enableRelayForwarding", true);
    sub["peers"].forEachArray([&](JsonVal p) {
        if (!p.isObject()) return;
        WgPeerConfig peer;
        peer.name = p.str("name");
        peer.publicKey = p.str("publicKey");
        peer.presharedKey = p.str("presharedKey");
        peer.endpoint = p.str("endpoint");
        int ka = p.i32("persistentKeepalive", 25);
        peer.persistentKeepalive = (ka >= 0 && ka <= 65535) ? static_cast<uint16_t>(ka) : 25;
        p["allowedIps"].forEachArray([&](JsonVal item) {
            if (item.isString()) {
                std::string s = trimCopy(item.str());
                if (!s.empty()) peer.allowedIps.push_back(std::move(s));
            }
        });
        if (!peer.publicKey.empty()) {
            cfg.peers.push_back(std::move(peer));
        }
    });
    return cfg;
}

WgConfig loadWgConfig() {
    auto doc = settings::read();
    return parseWgConfig(doc.root());
}

bool saveWgConfig(const WgConfig& cfg, std::string* err) {
    return settings::update([&](MutJsonVal root) {
        auto sub = root.addObj("wireguard");
        writeWgConfigJson(sub, cfg, true);
    }, err);
}

void writeWgConfigJson(MutJsonVal out, const WgConfig& cfg, bool includePrivate) {
    out.set("enabled", cfg.enabled)
       .set("publicKey", cfg.publicKey.empty() ? derivePublicKey(cfg.privateKey) : cfg.publicKey)
       .set("address", cfg.address)
       .set("listenPort", cfg.listenPort)
       .set("httpPort", cfg.httpPort)
       .set("mtu", cfg.mtu)
       .set("enableRelayForwarding", cfg.enableRelayForwarding);
    if (includePrivate) {
        out.set("privateKey", cfg.privateKey);
    }
    auto arr = out.addArr("peers");
    for (const auto& p : cfg.peers) {
        auto row = arr.pushObj();
        if (!p.name.empty()) row.set("name", p.name);
        row.set("publicKey", p.publicKey);
        if (includePrivate && !p.presharedKey.empty()) {
            row.set("presharedKey", p.presharedKey);
        }
        row.set("hasPsk", !p.presharedKey.empty());
        if (!p.endpoint.empty()) row.set("endpoint", p.endpoint);
        row.set("persistentKeepalive", p.persistentKeepalive);
        auto aips = row.addArr("allowedIps");
        for (const auto& cidr : p.allowedIps) aips.push(cidr);
    }
}

bool toTailwgConfig(const WgConfig& cfg, tailwg_config_t& out, std::string* err) {
    std::memset(&out, 0, sizeof(out));
    if (tailwg_key_from_base64(cfg.privateKey.c_str(), out.private_key) != 0) {
        if (err) *err = "Invalid WireGuard PrivateKey";
        return false;
    }
    std::string ipStr;
    uint8_t prefix = 24;
    if (!splitAddressCidr(cfg.address, ipStr, prefix) ||
        tailwg_parse_ipv4(ipStr.c_str(), &out.local_ip_be) != 0) {
        if (err) *err = "Invalid WireGuard Address (expected IPv4/CIDR, e.g. 10.77.0.1/24)";
        tailwg_zeroize(&out, sizeof(out));
        return false;
    }
    out.local_prefix_len = prefix;
    out.listen_port = cfg.listenPort;
    out.mtu = (cfg.mtu >= 576 && cfg.mtu <= 1500) ? cfg.mtu : WgConfig::kDefaultMtu;
    out.enable_relay_forwarding = cfg.enableRelayForwarding ? 1 : 0;

    if (cfg.peers.size() > TAILWG_MAX_PEERS) {
        if (err) *err = "Too many WireGuard peers (max 64)";
        tailwg_zeroize(&out, sizeof(out));
        return false;
    }
    for (const auto& p : cfg.peers) {
        tailwg_peer_config_t& dst = out.peers[out.peer_count];
        std::snprintf(dst.name, sizeof(dst.name), "%s", p.name.c_str());
        if (tailwg_key_from_base64(p.publicKey.c_str(), dst.public_key) != 0) {
            if (err) *err = "Invalid WireGuard peer PublicKey";
            tailwg_zeroize(&out, sizeof(out));
            return false;
        }
        if (!p.presharedKey.empty()) {
            if (tailwg_key_from_base64(p.presharedKey.c_str(), dst.preshared_key) != 0) {
                if (err) *err = "Invalid WireGuard peer PresharedKey";
                tailwg_zeroize(&out, sizeof(out));
                return false;
            }
            dst.has_psk = 1;
        }
        if (!p.endpoint.empty()) {
            if (tailwg_parse_endpoint_literal(p.endpoint.c_str(), dst.endpoint_host,
                                              sizeof(dst.endpoint_host), &dst.endpoint_port) != 0) {
                if (err) *err = "Invalid WireGuard peer Endpoint: " + p.endpoint;
                tailwg_zeroize(&out, sizeof(out));
                return false;
            }
        }
        for (const auto& cidrStr : p.allowedIps) {
            if (dst.allowed_ip_count >= TAILWG_MAX_ALLOWED_IPS) break;
            if (tailwg_parse_cidr(cidrStr.c_str(), &dst.allowed_ips[dst.allowed_ip_count]) != 0) {
                if (err) *err = "Invalid AllowedIPs CIDR: " + cidrStr;
                tailwg_zeroize(&out, sizeof(out));
                return false;
            }
            dst.allowed_ip_count++;
        }
        dst.persistent_keepalive_sec = p.persistentKeepalive;
        out.peer_count++;
    }
    return true;
}

bool fromTailwgConfig(const tailwg_config_t& in, WgConfig& cfg) {
    char privB64[TAILWG_B64_KEY_LEN]{};
    tailwg_key_to_base64(in.private_key, privB64);
    cfg.privateKey = privB64;
    tailwg_zeroize(privB64, sizeof(privB64));
    cfg.publicKey = derivePublicKey(cfg.privateKey);

    char ipStr[16]{};
    tailwg_format_ipv4(in.local_ip_be, ipStr);
    cfg.address = std::string(ipStr) + "/" + std::to_string(in.local_prefix_len ? in.local_prefix_len : 24);
    cfg.listenPort = in.listen_port;
    cfg.mtu = in.mtu ? in.mtu : WgConfig::kDefaultMtu;
    cfg.enableRelayForwarding = in.enable_relay_forwarding != 0;
    cfg.peers.clear();
    cfg.peers.reserve(in.peer_count);
    for (size_t i = 0; i < in.peer_count; ++i) {
        const auto& src = in.peers[i];
        WgPeerConfig dst;
        dst.name = src.name;
        char pubB64[TAILWG_B64_KEY_LEN]{};
        tailwg_key_to_base64(src.public_key, pubB64);
        dst.publicKey = pubB64;
        if (src.has_psk) {
            char pskB64[TAILWG_B64_KEY_LEN]{};
            tailwg_key_to_base64(src.preshared_key, pskB64);
            dst.presharedKey = pskB64;
            tailwg_zeroize(pskB64, sizeof(pskB64));
        }
        if (src.endpoint_host[0] && src.endpoint_port > 0) {
            dst.endpoint = std::string(src.endpoint_host) + ":" + std::to_string(src.endpoint_port);
        }
        for (size_t j = 0; j < src.allowed_ip_count; ++j) {
            char cip[16]{};
            tailwg_format_ipv4(src.allowed_ips[j].ip_be, cip);
            dst.allowedIps.push_back(std::string(cip) + "/" + std::to_string(src.allowed_ips[j].prefix_len));
        }
        dst.persistentKeepalive = src.persistent_keepalive_sec;
        cfg.peers.push_back(std::move(dst));
    }
    return true;
}

bool importWgConfText(std::string_view text, WgConfig& cfg, std::string* err) {
    std::string copy(text);
    tailwg_config_t parsed{};
    char errBuf[256]{};
    if (tailwg_parse_conf(copy.c_str(), &parsed, errBuf, sizeof(errBuf)) != 0) {
        if (err) *err = errBuf[0] ? errBuf : "Invalid WireGuard .conf";
        return false;
    }
    bool keepEnabled = cfg.enabled;
    uint16_t keepHttpPort = cfg.httpPort ? cfg.httpPort : WgConfig::kDefaultHttpPort;
    bool keepRelay = cfg.enableRelayForwarding;
    fromTailwgConfig(parsed, cfg);
    tailwg_zeroize(&parsed, sizeof(parsed));
    cfg.enabled = keepEnabled;
    cfg.httpPort = keepHttpPort;
    cfg.enableRelayForwarding = keepRelay;
    return true;
}

std::string exportWgConfText(const WgConfig& cfg, bool includePrivate) {
    tailwg_config_t raw{};
    if (!toTailwgConfig(cfg, raw, nullptr)) return {};
    std::string out(16384, '\0');
    int rc = tailwg_format_conf(&raw, includePrivate ? 1 : 0, out.data(), out.size());
    tailwg_zeroize(&raw, sizeof(raw));
    if (rc != 0) return {};
    out.resize(std::strlen(out.c_str()));
    return out;
}

std::string formatPeerSnippet(const WgConfig& cfg, std::string_view endpointHostPort, std::string_view name) {
    std::string pub = cfg.publicKey.empty() ? derivePublicKey(cfg.privateKey) : cfg.publicKey;
    std::string ip = cfg.localIp();
    std::string out = "[Peer]\n";
    if (!name.empty()) {
        out += "# Name = " + std::string(name) + "\n";
    }
    out += "PublicKey = " + pub + "\n";
    if (!ip.empty()) {
        out += "AllowedIPs = " + ip + "/32\n";
    }
    if (!endpointHostPort.empty()) {
        out += "Endpoint = " + std::string(endpointHostPort) + "\n";
    }
    out += "PersistentKeepalive = 25\n";
    return out;
}

std::vector<std::string> extractPeerTargetIps(const WgPeerConfig& peer) {
    std::vector<std::string> out;
    for (const auto& entry : peer.allowedIps) {
        tailwg_cidr_t cidr{};
        if (tailwg_parse_cidr(entry.c_str(), &cidr) == 0 && cidr.prefix_len == 32) {
            char ipBuf[16]{};
            tailwg_format_ipv4(cidr.ip_be, ipBuf);
            if (std::find(out.begin(), out.end(), ipBuf) == out.end()) {
                out.emplace_back(ipBuf);
            }
        }
    }
    return out;
}

bool peerIsHubCandidate(const WgPeerConfig& peer) {
    for (const auto& entry : peer.allowedIps) {
        tailwg_cidr_t cidr{};
        if (tailwg_parse_cidr(entry.c_str(), &cidr) == 0 && cidr.prefix_len < 32) {
            return true;
        }
    }
    return false;
}

} // namespace tv::wg
