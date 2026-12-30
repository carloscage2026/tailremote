#include "mdns/DirectMdnsBrowser.h"
#include "DirectNetwork.h"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <thread>
#include <utility>

namespace tv {
namespace {

constexpr const char* kMdnsGroup = "224.0.0.251";
constexpr uint16_t kMdnsPort = 5353;
constexpr const char* kDefaultServiceType = "_tailremote._tcp.local";
constexpr uint16_t kDnsTypeA = 1;
constexpr uint16_t kDnsTypePtr = 12;
constexpr uint16_t kDnsTypeTxt = 16;
constexpr uint16_t kDnsTypeSrv = 33;
constexpr uint16_t kDnsClassIn = 1;
constexpr int kProbeTimeoutMs = 800;

std::string toLowerAscii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

bool equalsIgnoreCase(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

std::string trimAscii(std::string_view s) {
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n')) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n')) {
        --end;
    }
    return std::string(s.substr(start, end - start));
}

uint16_t readU16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint32_t readU32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

bool readDnsName(const uint8_t* pkt, size_t pktLen, size_t& offset, std::string& out, bool preserveCase = false) {
    out.clear();
    size_t pos = offset;
    size_t nextAfter = 0;
    bool jumped = false;
    int jumps = 0;
    size_t totalBytes = 0;

    while (pos < pktLen) {
        uint8_t len = pkt[pos];
        if (len == 0) {
            if (!jumped) nextAfter = pos + 1;
            offset = nextAfter;
            return true;
        }
        if ((len & 0xC0u) == 0xC0u) {
            if (pos + 1 >= pktLen || ++jumps > 16) return false;
            size_t ptr = (static_cast<size_t>(len & 0x3Fu) << 8) | static_cast<size_t>(pkt[pos + 1]);
            if (ptr >= pktLen) return false;
            if (!jumped) {
                nextAfter = pos + 2;
                jumped = true;
            }
            pos = ptr;
            continue;
        }
        if ((len & 0xC0u) != 0 || pos + 1 + len > pktLen) return false;
        totalBytes += len + (out.empty() ? 0 : 1);
        if (totalBytes > 255) return false;
        if (!out.empty()) out.push_back('.');
        for (uint8_t i = 0; i < len; ++i) {
            char ch = static_cast<char>(pkt[pos + 1 + i]);
            out.push_back(preserveCase ? ch : static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
        }
        pos += 1u + len;
    }
    return false;
}

bool isUsableLanIPv4(std::string_view ip) {
    if (ip.empty()) return false;
    std::string ipStr(ip);
    in_addr addr{};
    if (InetPtonA(AF_INET, ipStr.c_str(), &addr) != 1) return false;
    uint32_t hostOrder = ntohl(addr.S_un.S_addr);
    uint8_t first = static_cast<uint8_t>((hostOrder >> 24) & 0xFFu);
    if (first == 0 || first == 127 || first >= 224) return false;
    return !isExcludedDirectIPv4(ipStr);
}

std::string normalizeDeviceType(std::string_view os) {
    if (equalsIgnoreCase(os, "ios") || equalsIgnoreCase(os, "android")) return "phone";
    return "laptop";
}

std::optional<int> tcpProbeLatencyMs(const std::string& host, uint16_t port, int timeoutMs) {
    if (host.empty() || port == 0) return std::nullopt;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (InetPtonA(AF_INET, host.c_str(), &addr.sin_addr) != 1) return std::nullopt;

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return std::nullopt;
    u_long nonBlock = 1;
    ioctlsocket(s, FIONBIO, &nonBlock);

    auto start = std::chrono::steady_clock::now();
    int rc = connect(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
    if (rc == 0) {
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count();
        closesocket(s);
        return static_cast<int>(std::max<long long>(1, ms));
    }
    int err = WSAGetLastError();
    if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
        closesocket(s);
        return std::nullopt;
    }

    WSAPOLLFD pfd{};
    pfd.fd = s;
    pfd.events = POLLOUT;
    int pollRc = WSAPoll(&pfd, 1, timeoutMs);
    if (pollRc > 0 && (pfd.revents & POLLOUT) && !(pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
        int soErr = 0;
        int soLen = sizeof(soErr);
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &soLen) == 0 && soErr == 0) {
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start).count();
            closesocket(s);
            return static_cast<int>(std::max<long long>(1, ms));
        }
    }
    closesocket(s);
    return std::nullopt;
}

bool appendDnsName(std::vector<uint8_t>& out, const std::string& dotted) {
    size_t start = 0;
    while (start < dotted.size()) {
        size_t dot = dotted.find('.', start);
        size_t end = (dot == std::string::npos) ? dotted.size() : dot;
        size_t len = end - start;
        if (len == 0 || len > 63) return false;
        out.push_back(static_cast<uint8_t>(len));
        out.insert(out.end(), dotted.begin() + static_cast<ptrdiff_t>(start),
                   dotted.begin() + static_cast<ptrdiff_t>(end));
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    out.push_back(0);
    return true;
}

std::string normalizeServiceSuffix(const std::string& serviceType) {
    std::string s = toLowerAscii(trimAscii(serviceType));
    while (!s.empty() && s.back() == '.') s.pop_back();
    return s.empty() ? std::string(kDefaultServiceType) : s;
}

bool endsWithServiceType(const std::string& fqdnLower, const std::string& svcLower) {
    if (fqdnLower.size() <= svcLower.size() + 1) return false;
    size_t pos = fqdnLower.size() - svcLower.size();
    return fqdnLower[pos - 1] == '.' && fqdnLower.compare(pos, svcLower.size(), svcLower) == 0;
}

std::string fallbackNameFromInstance(const std::string& instanceFqdn, const std::string& svcLower) {
    if (endsWithServiceType(toLowerAscii(instanceFqdn), svcLower)) {
        return instanceFqdn.substr(0, instanceFqdn.size() - svcLower.size() - 1);
    }
    return instanceFqdn;
}

void sortPeersByName(std::vector<TailnetPeer>& list) {
    std::sort(list.begin(), list.end(), [](const TailnetPeer& a, const TailnetPeer& b) {
        if (a.available != b.available) return a.available > b.available;
        return toLowerAscii(a.name) < toLowerAscii(b.name);
    });
}

} // namespace

std::vector<uint8_t> buildDirectMdnsPtrQuery(const std::string& serviceType) {
    std::string svc = normalizeServiceSuffix(serviceType);
    std::vector<uint8_t> pkt;
    pkt.reserve(16 + svc.size() + 2);
    // Header: ID=0, flags=0, QDCOUNT=1, AN/NS/AR=0
    pkt.insert(pkt.end(), {0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0});
    if (!appendDnsName(pkt, svc)) return {};
    // QTYPE=PTR (12), QCLASS=IN (1) with unicast-response bit cleared (multicast reply)
    pkt.push_back(static_cast<uint8_t>(kDnsTypePtr >> 8));
    pkt.push_back(static_cast<uint8_t>(kDnsTypePtr & 0xFFu));
    pkt.push_back(static_cast<uint8_t>(kDnsClassIn >> 8));
    pkt.push_back(static_cast<uint8_t>(kDnsClassIn & 0xFFu));
    return pkt;
}

std::vector<DiscoveredLanPeer> parseDirectMdnsResponse(
    const uint8_t* pkt,
    size_t len,
    const std::string& serviceType) {
    if (!pkt || len < 12) return {};
    const uint16_t flags = readU16(pkt + 2);
    if ((flags & 0x8000u) == 0 || (flags & 0x000Fu) != 0) return {}; // Must be response with RCODE=0

    const uint16_t qdcount = readU16(pkt + 4);
    const uint16_t ancount = readU16(pkt + 6);
    const uint16_t nscount = readU16(pkt + 8);
    const uint16_t arcount = readU16(pkt + 10);
    const std::string svcLower = normalizeServiceSuffix(serviceType);

    size_t off = 12;
    for (uint16_t i = 0; i < qdcount; ++i) {
        std::string ignored;
        if (!readDnsName(pkt, len, off, ignored) || off + 4 > len) return {};
        off += 4;
    }

    struct Partial {
        std::string rawInstance;
        std::string displayName;
        std::string os;
        std::string deviceId;
        std::string txtHost;
        std::string srvTargetLower;
        uint16_t srvPort = 0;
        uint16_t txtPort = 0;
        std::string scheme;
        std::string tailscaleUrl;
        uint32_t ttl = 120;
        bool hasPtr = false;
        bool hasSrv = false;
        bool hasTxt = false;
    };

    std::map<std::string, Partial> instances;
    std::map<std::string, std::string> hostIPs;
    const size_t totalRR = static_cast<size_t>(ancount) + static_cast<size_t>(nscount) + static_cast<size_t>(arcount);

    for (size_t i = 0; i < totalRR && off < len; ++i) {
        std::string rrNameRaw;
        if (!readDnsName(pkt, len, off, rrNameRaw, true)) break;
        if (off + 10 > len) break;
        const uint16_t rrType = readU16(pkt + off);
        const uint16_t rrClass = readU16(pkt + off + 2) & 0x7FFFu;
        const uint32_t rrTtl = readU32(pkt + off + 4);
        const uint16_t rdlen = readU16(pkt + off + 8);
        off += 10;
        if (off + rdlen > len) break;
        const size_t rdataStart = off;
        const size_t rdataEnd = off + rdlen;
        off = rdataEnd;

        if (rrClass != kDnsClassIn) continue;
        const bool isAuthority = (i >= ancount && i < static_cast<size_t>(ancount) + nscount);
        if (isAuthority) continue;

        const std::string rrNameLower = toLowerAscii(rrNameRaw);
        if (rrType == kDnsTypePtr && rrNameLower == svcLower) {
            size_t pOff = rdataStart;
            std::string targetRaw;
            if (!readDnsName(pkt, len, pOff, targetRaw, true)) continue;
            std::string targetLower = toLowerAscii(targetRaw);
            if (!endsWithServiceType(targetLower, svcLower)) continue;
            auto& entry = instances[targetLower];
            if (entry.rawInstance.empty()) entry.rawInstance = targetRaw;
            entry.hasPtr = true;
            entry.ttl = rrTtl;
        } else if (rrType == kDnsTypeSrv && endsWithServiceType(rrNameLower, svcLower)) {
            if (rdlen < 7) continue;
            uint16_t port = readU16(pkt + rdataStart + 4);
            size_t tOff = rdataStart + 6;
            std::string targetLower;
            if (!readDnsName(pkt, len, tOff, targetLower, false)) continue;
            auto& entry = instances[rrNameLower];
            if (entry.rawInstance.empty()) entry.rawInstance = rrNameRaw;
            entry.hasSrv = true;
            entry.srvPort = port;
            entry.srvTargetLower = std::move(targetLower);
            if (entry.ttl == 0 || rrTtl < entry.ttl) entry.ttl = rrTtl;
        } else if (rrType == kDnsTypeTxt && endsWithServiceType(rrNameLower, svcLower)) {
            auto& entry = instances[rrNameLower];
            if (entry.rawInstance.empty()) entry.rawInstance = rrNameRaw;
            entry.hasTxt = true;
            if (!entry.hasPtr && !entry.hasSrv) entry.ttl = rrTtl;
            else if (rrTtl == 0) entry.ttl = 0;

            size_t tOff = rdataStart;
            while (tOff < rdataEnd) {
                uint8_t slen = pkt[tOff++];
                if (tOff + slen > rdataEnd) break;
                std::string_view kv(reinterpret_cast<const char*>(pkt + tOff), slen);
                tOff += slen;
                size_t eq = kv.find('=');
                if (eq == std::string_view::npos || eq == 0) continue;
                std::string k = toLowerAscii(trimAscii(kv.substr(0, eq)));
                std::string v = trimAscii(kv.substr(eq + 1));
                if (k == "name") entry.displayName = std::move(v);
                else if (k == "os") entry.os = std::move(v);
                else if (k == "id") entry.deviceId = std::move(v);
                else if (k == "host") entry.txtHost = std::move(v);
                else if (k == "scheme") entry.scheme = toLowerAscii(v);
                else if (k == "url") entry.tailscaleUrl = std::move(v);
                else if (k == "port") {
                    unsigned long parsed = std::strtoul(v.c_str(), nullptr, 10);
                    if (parsed > 0 && parsed <= 65535) entry.txtPort = static_cast<uint16_t>(parsed);
                }
            }
        } else if (rrType == kDnsTypeA && rdlen == 4 && rrTtl > 0) {
            char ipBuf[INET_ADDRSTRLEN]{};
            in_addr addr{};
            std::memcpy(&addr.S_un.S_addr, pkt + rdataStart, 4);
            if (InetNtopA(AF_INET, &addr, ipBuf, sizeof(ipBuf))) {
                std::string ipStr(ipBuf);
                if (isUsableLanIPv4(ipStr) && hostIPs.find(rrNameLower) == hostIPs.end()) {
                    hostIPs[rrNameLower] = std::move(ipStr);
                }
            }
        }
    }

    std::vector<DiscoveredLanPeer> out;
    out.reserve(instances.size());
    for (const auto& [instLower, p] : instances) {
        DiscoveredLanPeer d;
        d.instanceName = instLower;
        d.displayName = !p.displayName.empty() ? p.displayName : fallbackNameFromInstance(p.rawInstance, svcLower);
        d.os = p.os;
        d.deviceId = p.deviceId;
        d.tailscaleUrl = p.tailscaleUrl;
        d.ttl = p.ttl;
        d.scheme = (p.scheme == "https") ? "https" : (p.scheme.empty() || p.scheme == "http" ? "http" : "");
        if (!p.txtHost.empty() && isUsableLanIPv4(p.txtHost)) {
            d.host = p.txtHost;
        } else if (!p.srvTargetLower.empty()) {
            if (auto it = hostIPs.find(p.srvTargetLower); it != hostIPs.end()) {
                d.host = it->second;
            }
        }
        // Only treat the entry as a LAN direct endpoint if it explicitly advertises direct info
        // (scheme/host in TXT) or has no Tailscale-only URL.
        const bool hasDirectTxt = !p.txtHost.empty() || !p.scheme.empty() || p.txtPort > 0;
        const bool hasDirect = hasDirectTxt || p.tailscaleUrl.empty();
        if (hasDirect) {
            d.port = p.txtPort > 0 ? p.txtPort : p.srvPort;
        } else {
            d.port = 0;
        }
        out.push_back(std::move(d));
    }
    return out;
}

std::vector<TailnetPeer> mergeLanPeers(
    std::vector<TailnetPeer> existing,
    const std::vector<DiscoveredLanPeer>& lanCandidates,
    const std::string& selfDeviceId,
    const std::vector<std::string>& selfIPs,
    uint16_t selfDirectPort) {
    auto isSelfIP = [&](const std::string& ip) {
        for (const auto& sip : selfIPs) {
            if (sip == ip) return true;
        }
        return false;
    };

    std::vector<std::string> seenLanIds;
    std::vector<std::string> seenLanEndpoints;
    bool added = false;

    for (const auto& c : lanCandidates) {
        if (c.ttl == 0 || c.port == 0 || !isUsableLanIPv4(c.host)) continue;
        std::string scheme = toLowerAscii(c.scheme);
        if (scheme.empty()) scheme = "http";
        if (scheme != "http" && scheme != "https") continue;

        // Filter out self.
        if (!selfDeviceId.empty() && !c.deviceId.empty() && equalsIgnoreCase(selfDeviceId, c.deviceId)) {
            continue;
        }
        if (selfDirectPort > 0 && c.port == selfDirectPort && isSelfIP(c.host)) {
            continue;
        }

        // Deduplicate against already-discovered LAN candidates.
        std::string devKey = toLowerAscii(c.deviceId);
        std::string epKey = c.host + ":" + std::to_string(c.port);
        if (!devKey.empty() && std::find(seenLanIds.begin(), seenLanIds.end(), devKey) != seenLanIds.end()) {
            continue;
        }
        if (std::find(seenLanEndpoints.begin(), seenLanEndpoints.end(), epKey) != seenLanEndpoints.end()) {
            continue;
        }

        // Option A: deduplicate against online Tailscale/WireGuard peers by deviceId.
        // If an offline peer shares this deviceId, replace it with the live LAN peer.
        bool skipOnlineDup = false;
        size_t replaceIdx = existing.size();
        if (!devKey.empty()) {
            for (size_t i = 0; i < existing.size(); ++i) {
                if (!existing[i].deviceId.empty() && equalsIgnoreCase(existing[i].deviceId, c.deviceId)) {
                    if (existing[i].available) {
                        skipOnlineDup = true;
                        break;
                    }
                    replaceIdx = i;
                }
            }
        }
        if (skipOnlineDup) continue;

        TailnetPeer peer;
        peer.id = !c.deviceId.empty() ? ("lan:" + c.deviceId) : ("lan:" + epKey);
        peer.deviceId = c.deviceId;
        peer.name = !c.displayName.empty() ? c.displayName : c.host;
        peer.hostName = c.displayName;
        peer.dns = c.host;
        peer.os = c.os;
        peer.url = scheme + "://" + c.host + ":" + std::to_string(c.port);
        peer.deviceType = normalizeDeviceType(c.os);
        peer.online = true;
        peer.available = true;
        peer.viewing = false;
        peer.latencyMs = c.latencyMs;
        peer.networkPath = "lan";

        if (replaceIdx < existing.size()) {
            existing[replaceIdx] = std::move(peer);
        } else {
            existing.push_back(std::move(peer));
        }
        if (!devKey.empty()) seenLanIds.push_back(std::move(devKey));
        seenLanEndpoints.push_back(std::move(epKey));
        added = true;
    }

    if (added) sortPeersByName(existing);
    return existing;
}

struct DirectMdnsBrowser::Impl {
    struct CachedEntry {
        DiscoveredLanPeer peer;
        std::chrono::steady_clock::time_point expiresAt;
    };

    mutable std::mutex mu;
    std::map<std::string, CachedEntry> cache;
    std::vector<DiscoveredLanPeer> probedCache;
    std::chrono::steady_clock::time_point lastProbe{};
    std::atomic_bool running{false};
    std::thread listener;
    SOCKET sock = INVALID_SOCKET;
    std::vector<std::string> joinedIfaces;

    static void mergePacketRecords(std::map<std::string, CachedEntry>& map,
                                   const std::vector<DiscoveredLanPeer>& parsed,
                                   std::chrono::steady_clock::time_point now) {
        for (const auto& rec : parsed) {
            if (rec.instanceName.empty()) continue;
            if (rec.ttl == 0) {
                map.erase(rec.instanceName);
                continue;
            }
            const uint32_t clampedTtl = std::clamp<uint32_t>(rec.ttl, 15, 300);
            auto it = map.find(rec.instanceName);
            if (it == map.end()) {
                if (rec.host.empty() && rec.port == 0 && rec.displayName.empty()) continue;
                map[rec.instanceName] = {rec, now + std::chrono::seconds(clampedTtl)};
            } else {
                auto& dst = it->second.peer;
                if (!rec.displayName.empty()) dst.displayName = rec.displayName;
                if (!rec.os.empty()) dst.os = rec.os;
                if (!rec.deviceId.empty()) dst.deviceId = rec.deviceId;
                if (!rec.host.empty()) dst.host = rec.host;
                if (rec.port > 0) dst.port = rec.port;
                if (!rec.scheme.empty()) dst.scheme = rec.scheme;
                if (!rec.tailscaleUrl.empty()) dst.tailscaleUrl = rec.tailscaleUrl;
                dst.ttl = rec.ttl;
                it->second.expiresAt = now + std::chrono::seconds(clampedTtl);
            }
        }
        for (auto it = map.begin(); it != map.end();) {
            if (it->second.expiresAt <= now) it = map.erase(it);
            else ++it;
        }
    }

    void joinActiveInterfacesLocked(SOCKET s) {
        auto ifaces = listDirectInterfaces();
        for (const auto& iface : ifaces) {
            if (std::find(joinedIfaces.begin(), joinedIfaces.end(), iface.address) != joinedIfaces.end()) {
                continue;
            }
            ip_mreq mreq{};
            if (InetPtonA(AF_INET, kMdnsGroup, &mreq.imr_multiaddr) == 1 &&
                InetPtonA(AF_INET, iface.address.c_str(), &mreq.imr_interface) == 1) {
                if (setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP,
                               reinterpret_cast<const char*>(&mreq), sizeof(mreq)) == 0) {
                    joinedIfaces.push_back(iface.address);
                }
            }
        }
    }

    void sendQuery() {
        auto query = buildDirectMdnsPtrQuery();
        if (query.empty()) return;

        SOCKET s = INVALID_SOCKET;
        std::vector<std::string> ifaces;
        {
            std::lock_guard lock(mu);
            s = sock;
            if (s == INVALID_SOCKET) return;
            joinActiveInterfacesLocked(s);
            ifaces = joinedIfaces;
        }

        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(kMdnsPort);
        InetPtonA(AF_INET, kMdnsGroup, &dst.sin_addr);

        if (ifaces.empty()) {
            sendto(s, reinterpret_cast<const char*>(query.data()), static_cast<int>(query.size()),
                   0, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
            return;
        }
        for (const auto& ip : ifaces) {
            in_addr ifAddr{};
            if (InetPtonA(AF_INET, ip.c_str(), &ifAddr) != 1) continue;
            setsockopt(s, IPPROTO_IP, IP_MULTICAST_IF,
                       reinterpret_cast<const char*>(&ifAddr), sizeof(ifAddr));
            sendto(s, reinterpret_cast<const char*>(query.data()), static_cast<int>(query.size()),
                   0, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
        }
    }

    void runLoop() {
        uint8_t buf[2048];
        while (running.load(std::memory_order_acquire)) {
            SOCKET s = INVALID_SOCKET;
            {
                std::lock_guard lock(mu);
                s = sock;
            }
            if (s == INVALID_SOCKET) break;

            WSAPOLLFD pfd{};
            pfd.fd = s;
            pfd.events = POLLIN;
            int rc = WSAPoll(&pfd, 1, 250);
            if (rc <= 0 || !(pfd.revents & POLLIN)) continue;

            sockaddr_in src{};
            int srcLen = sizeof(src);
            int n = recvfrom(s, reinterpret_cast<char*>(buf), sizeof(buf), 0,
                             reinterpret_cast<sockaddr*>(&src), &srcLen);
            if (n < 12) continue;

            auto parsed = parseDirectMdnsResponse(buf, static_cast<size_t>(n));
            if (parsed.empty()) continue;

            auto now = std::chrono::steady_clock::now();
            std::lock_guard lock(mu);
            mergePacketRecords(cache, parsed, now);
        }
    }

    void start() {
        bool expected = false;
        if (!running.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
            return;
        }

        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);

        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s == INVALID_SOCKET) {
            running.store(false, std::memory_order_release);
            return;
        }
        BOOL reuse = TRUE;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));

        sockaddr_in bindAddr{};
        bindAddr.sin_family = AF_INET;
        bindAddr.sin_port = htons(kMdnsPort);
        bindAddr.sin_addr.s_addr = htonl(INADDR_ANY);
        if (bind(s, reinterpret_cast<const sockaddr*>(&bindAddr), sizeof(bindAddr)) != 0) {
            closesocket(s);
            running.store(false, std::memory_order_release);
            return;
        }

        unsigned char ttl = 255;
        unsigned char loop = 1;
        setsockopt(s, IPPROTO_IP, IP_MULTICAST_TTL, reinterpret_cast<const char*>(&ttl), sizeof(ttl));
        setsockopt(s, IPPROTO_IP, IP_MULTICAST_LOOP, reinterpret_cast<const char*>(&loop), sizeof(loop));

        {
            std::lock_guard lock(mu);
            sock = s;
            joinedIfaces.clear();
            joinActiveInterfacesLocked(s);
            if (joinedIfaces.empty()) {
                ip_mreq mreq{};
                if (InetPtonA(AF_INET, kMdnsGroup, &mreq.imr_multiaddr) == 1) {
                    mreq.imr_interface.s_addr = htonl(INADDR_ANY);
                    setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP,
                               reinterpret_cast<const char*>(&mreq), sizeof(mreq));
                }
            }
        }

        listener = std::thread([this] { runLoop(); });
        sendQuery();
    }

    void stop() {
        bool wasRunning = running.exchange(false, std::memory_order_acq_rel);
        SOCKET s = INVALID_SOCKET;
        {
            std::lock_guard lock(mu);
            s = sock;
            sock = INVALID_SOCKET;
            joinedIfaces.clear();
        }
        if (s != INVALID_SOCKET) {
            closesocket(s);
        }
        if (wasRunning && listener.joinable()) {
            listener.join();
        }
    }

    ~Impl() {
        stop();
    }
};

DirectMdnsBrowser::DirectMdnsBrowser() : impl_(std::make_unique<Impl>()) {}
DirectMdnsBrowser::~DirectMdnsBrowser() = default;

void DirectMdnsBrowser::start() {
    impl_->start();
}

void DirectMdnsBrowser::stop() {
    impl_->stop();
}

std::vector<TailnetPeer> DirectMdnsBrowser::discoverPeers(
    bool forceRefresh,
    const std::string& selfDeviceId,
    const std::vector<std::string>& selfIPs,
    uint16_t selfDirectPort) {
    if (!impl_->running.load(std::memory_order_acquire)) {
        return {};
    }

    const auto now = std::chrono::steady_clock::now();
    bool needProbe = forceRefresh;
    {
        std::lock_guard lock(impl_->mu);
        if (impl_->lastProbe == std::chrono::steady_clock::time_point{} ||
            (now - impl_->lastProbe) >= std::chrono::seconds(5)) {
            needProbe = true;
        }
        if (!needProbe) {
            return mergeLanPeers({}, impl_->probedCache, selfDeviceId, selfIPs, selfDirectPort);
        }
    }

    impl_->sendQuery();
    Sleep(forceRefresh ? 250 : 120);

    std::vector<DiscoveredLanPeer> candidates;
    {
        std::lock_guard lock(impl_->mu);
        const auto cur = std::chrono::steady_clock::now();
        for (auto it = impl_->cache.begin(); it != impl_->cache.end();) {
            if (it->second.expiresAt <= cur) {
                it = impl_->cache.erase(it);
                continue;
            }
            const auto& p = it->second.peer;
            if (p.port > 0 && isUsableLanIPv4(p.host)) {
                candidates.push_back(p);
            }
            ++it;
        }
    }

    // Filter out self before probing TCP reachability.
    std::erase_if(candidates, [&](const DiscoveredLanPeer& c) {
        if (!selfDeviceId.empty() && !c.deviceId.empty() && equalsIgnoreCase(selfDeviceId, c.deviceId)) {
            return true;
        }
        if (selfDirectPort > 0 && c.port == selfDirectPort &&
            std::find(selfIPs.begin(), selfIPs.end(), c.host) != selfIPs.end()) {
            return true;
        }
        return false;
    });

    // Probe TCP reachability concurrently for RTT latency and liveness filtering.
    std::vector<std::optional<int>> latencies(candidates.size());
    if (!candidates.empty()) {
        std::vector<std::thread> workers;
        workers.reserve(candidates.size());
        for (size_t i = 0; i < candidates.size(); ++i) {
            workers.emplace_back([&, i] {
                latencies[i] = tcpProbeLatencyMs(candidates[i].host, candidates[i].port, kProbeTimeoutMs);
            });
        }
        for (auto& w : workers) w.join();
    }

    std::vector<DiscoveredLanPeer> alive;
    alive.reserve(candidates.size());
    for (size_t i = 0; i < candidates.size(); ++i) {
        if (latencies[i]) {
            candidates[i].latencyMs = *latencies[i];
            alive.push_back(std::move(candidates[i]));
        }
    }

    {
        std::lock_guard lock(impl_->mu);
        impl_->probedCache = alive;
        impl_->lastProbe = std::chrono::steady_clock::now();
    }
    return mergeLanPeers({}, alive, selfDeviceId, selfIPs, selfDirectPort);
}

} // namespace tv
