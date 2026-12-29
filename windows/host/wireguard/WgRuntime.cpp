#include "WgRuntime.h"
#include "WgSdpRewrite.h"
#include "Json.h"
#include "Log.h"
#include "SmallContainers.h"
#include <ws2tcpip.h>
#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>

namespace tv::wg {
namespace {

uint64_t nowMs() {
    return GetTickCount64();
}

bool setNonBlocking(SOCKET s) {
    u_long mode = 1;
    return ioctlsocket(s, FIONBIO, &mode) == 0;
}

std::string ipToStr(uint32_t ipBe) {
    char buf[16]{};
    tailwg_format_ipv4(ipBe, buf);
    return buf;
}

uint32_t strToIp(const std::string& s) {
    uint32_t ip = 0;
    if (tailwg_parse_ipv4(s.c_str(), &ip) != 0) return 0;
    return ip;
}

std::string trimCopy(std::string_view s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string_view::npos) return {};
    size_t b = s.find_last_not_of(" \t\r\n");
    return std::string(s.substr(a, b - a + 1));
}

std::string toLowerCopy(std::string_view s) {
    std::string out(s);
    for (auto& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

bool resolveIPv4Endpoint(const std::string& host, uint16_t port, tailwg_endpoint_t& out) {
    out = {};
    if (host.empty() || port == 0) return false;
    uint32_t lit = 0;
    if (tailwg_parse_ipv4(host.c_str(), &lit) == 0) {
        out.ip_be = lit;
        out.port = port;
        out.valid = 1;
        return true;
    }
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    addrinfo* res = nullptr;
    std::string portStr = std::to_string(port);
    if (getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0 || !res) {
        return false;
    }
    auto* sin = reinterpret_cast<sockaddr_in*>(res->ai_addr);
    out.ip_be = sin->sin_addr.s_addr;
    out.port = port;
    out.valid = 1;
    freeaddrinfo(res);
    return true;
}

SOCKET createLoopbackTcpListener(uint16_t& portOut) {
    portOut = 0;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        listen(s, 32) != 0 ||
        !setNonBlocking(s)) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    int alen = sizeof(addr);
    if (getsockname(s, reinterpret_cast<sockaddr*>(&addr), &alen) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    portOut = ntohs(addr.sin_port);
    return s;
}

SOCKET createLoopbackUdpSocket(uint16_t& portOut) {
    portOut = 0;
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    int bufSize = 1024 * 1024;
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<char*>(&bufSize), sizeof(bufSize));
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<char*>(&bufSize), sizeof(bufSize));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        !setNonBlocking(s)) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    int alen = sizeof(addr);
    if (getsockname(s, reinterpret_cast<sockaddr*>(&addr), &alen) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    portOut = ntohs(addr.sin_port);
    return s;
}

struct ParsedHttpHead {
    bool complete = false;
    bool valid = false;
    std::string method;
    std::string target;
    std::string origin;
    bool isChunked = false;
    bool hasContentLength = false;
    uint64_t contentLength = 0;
    std::vector<std::pair<std::string, std::string>> headers;
    size_t bodyOffset = 0;
};

ParsedHttpHead parseHttpRequestHead(const std::string& buf) {
    ParsedHttpHead out;
    size_t end = buf.find("\r\n\r\n");
    if (end == std::string::npos) return out;
    out.complete = true;
    out.bodyOffset = end + 4;

    size_t pos = 0;
    size_t lineEnd = buf.find("\r\n", pos);
    std::string reqLine = buf.substr(pos, lineEnd - pos);
    pos = lineEnd + 2;

    size_t sp1 = reqLine.find(' ');
    if (sp1 == std::string::npos) return out;
    size_t sp2 = reqLine.find(' ', sp1 + 1);
    if (sp2 == std::string::npos) return out;
    out.method = reqLine.substr(0, sp1);
    out.target = reqLine.substr(sp1 + 1, sp2 - sp1 - 1);

    while (pos < end) {
        size_t next = buf.find("\r\n", pos);
        if (next == std::string::npos || next > end) next = end;
        std::string line = buf.substr(pos, next - pos);
        pos = next + 2;
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string k = trimCopy(std::string_view(line).substr(0, colon));
        std::string v = trimCopy(std::string_view(line).substr(colon + 1));
        std::string lk = toLowerCopy(k);
        if (lk == "origin") out.origin = v;
        if (lk == "transfer-encoding" && toLowerCopy(v).find("chunked") != std::string::npos) {
            out.isChunked = true;
        }
        if (lk == "content-length") {
            uint64_t cl = 0;
            auto [p, ec] = std::from_chars(v.data(), v.data() + v.size(), cl);
            if (ec == std::errc{} && p == v.data() + v.size()) {
                out.hasContentLength = true;
                out.contentLength = cl;
            }
        }
        out.headers.emplace_back(std::move(k), std::move(v));
    }
    out.valid = !out.method.empty() && !out.target.empty();
    return out;
}

std::string buildRewrittenRequest(const ParsedHttpHead& head,
                                  const std::string& targetAuthority,
                                  const std::string& bodyPrefix) {
    std::string out = head.method + " " + head.target + " HTTP/1.1\r\n";
    out += "Host: " + targetAuthority + "\r\n";
    bool hadOrigin = false;
    bool hadConn = false;
    for (const auto& [k, v] : head.headers) {
        std::string lk = toLowerCopy(k);
        if (lk == "host") continue;
        if (lk == "origin") {
            hadOrigin = true;
            out += "Origin: http://" + targetAuthority + "\r\n";
            continue;
        }
        if (lk == "connection") {
            hadConn = true;
            out += "Connection: close\r\n";
            continue;
        }
        out += k + ": " + v + "\r\n";
    }
    (void)hadOrigin;
    if (!hadConn) {
        out += "Connection: close\r\n";
    }
    out += "\r\n";
    out += bodyPrefix;
    return out;
}

bool isHttpResponseComplete(const std::string& raw) {
    size_t hdrEnd = raw.find("\r\n\r\n");
    if (hdrEnd == std::string::npos) return false;
    std::string lowerHdrs = toLowerCopy(std::string_view(raw).substr(0, hdrEnd));
    size_t bodyStart = hdrEnd + 4;
    if (lowerHdrs.find("transfer-encoding: chunked") != std::string::npos ||
        lowerHdrs.find("transfer-encoding:chunked") != std::string::npos) {
        return raw.find("\r\n0\r\n\r\n", hdrEnd) != std::string::npos ||
               raw.substr(bodyStart) == "0\r\n\r\n";
    }
    size_t clPos = lowerHdrs.find("content-length:");
    if (clPos != std::string::npos) {
        size_t valStart = clPos + 15;
        while (valStart < lowerHdrs.size() && (lowerHdrs[valStart] == ' ' || lowerHdrs[valStart] == '\t')) ++valStart;
        size_t valEnd = lowerHdrs.find("\r\n", valStart);
        if (valEnd == std::string::npos) valEnd = lowerHdrs.size();
        uint64_t cl = 0;
        auto [p, ec] = std::from_chars(lowerHdrs.data() + valStart, lowerHdrs.data() + valEnd, cl);
        if (ec == std::errc{} && p == lowerHdrs.data() + valEnd) {
            return (raw.size() - bodyStart) >= cl;
        }
    }
    return false;
}

bool parseHttpResponse(const std::string& raw, int& statusOut, std::string& headersOut, std::string& bodyOut) {
    statusOut = 0;
    size_t hdrEnd = raw.find("\r\n\r\n");
    if (hdrEnd == std::string::npos) return false;
    size_t lineEnd = raw.find("\r\n");
    if (lineEnd == std::string::npos || lineEnd > hdrEnd) return false;
    std::string statusLine = raw.substr(0, lineEnd);
    size_t sp1 = statusLine.find(' ');
    if (sp1 == std::string::npos) return false;
    size_t sp2 = statusLine.find(' ', sp1 + 1);
    std::string codeStr = statusLine.substr(sp1 + 1, (sp2 == std::string::npos ? statusLine.size() : sp2) - sp1 - 1);
    int code = 0;
    auto [p, ec] = std::from_chars(codeStr.data(), codeStr.data() + codeStr.size(), code);
    if (ec != std::errc{} || p != codeStr.data() + codeStr.size()) return false;
    statusOut = code;
    headersOut = raw.substr(lineEnd + 2, hdrEnd - (lineEnd + 2));
    bodyOut = raw.substr(hdrEnd + 4);
    return true;
}

std::string decodeChunkedIfNeeded(const std::string& headers, const std::string& body) {
    if (toLowerCopy(headers).find("transfer-encoding: chunked") == std::string::npos &&
        toLowerCopy(headers).find("transfer-encoding:chunked") == std::string::npos) {
        return body;
    }
    std::string out;
    size_t pos = 0;
    while (pos < body.size()) {
        size_t nl = body.find("\r\n", pos);
        if (nl == std::string::npos) break;
        std::string szStr = body.substr(pos, nl - pos);
        size_t semi = szStr.find(';');
        if (semi != std::string::npos) szStr.resize(semi);
        szStr = trimCopy(szStr);
        size_t chunkLen = 0;
        auto [end, ec] = std::from_chars(szStr.data(), szStr.data() + szStr.size(), chunkLen, 16);
        if (ec != std::errc{} || end != szStr.data() + szStr.size()) break;
        pos = nl + 2;
        if (chunkLen == 0) break;
        if (pos + chunkLen > body.size()) break;
        out.append(body, pos, chunkLen);
        pos += chunkLen + 2;
    }
    return out;
}

bool shouldRewriteOfferPath(const std::string& method, const std::string& target) {
    if (method != "POST") return false;
    std::string path = target;
    if (auto q = path.find('?'); q != std::string::npos) path.resize(q);
    if (path == "/api/offer") return true;
    if (path.rfind("/api/sessions/", 0) == 0) {
        std::string rest = path.substr(14);
        return !rest.empty() && rest.find('/') == std::string::npos;
    }
    return false;
}

std::string replaceContentLengthAndConnectionClose(const std::string& rawHeaders, size_t newBodyLen) {
    std::string out;
    size_t pos = 0;
    while (pos < rawHeaders.size()) {
        size_t next = rawHeaders.find("\r\n", pos);
        if (next == std::string::npos) next = rawHeaders.size();
        std::string line = rawHeaders.substr(pos, next - pos);
        pos = (next == rawHeaders.size()) ? next : next + 2;
        std::string lower = toLowerCopy(line);
        if (lower.rfind("content-length:", 0) == 0 ||
            lower.rfind("transfer-encoding:", 0) == 0 ||
            lower.rfind("connection:", 0) == 0) {
            continue;
        }
        out += line + "\r\n";
    }
    out += "Content-Length: " + std::to_string(newBodyLen) + "\r\n";
    out += "Connection: close\r\n";
    return out;
}

struct InboundHttpBridge {
    int wgConnId = -1;
    SOCKET localSock = INVALID_SOCKET;
    uint16_t localClientPort = 0;
    bool localConnected = false;
    bool wgClosed = false;
    bool localClosed = false;
    std::string toLocal;
    std::string toWg;
};

struct InboundUdpFlow {
    uint32_t peerIpBe = 0;
    uint16_t peerSrcPort = 0;
    uint16_t rtcLocalPort = 0;
    SOCKET localSock = INVALID_SOCKET;
    uint64_t lastActiveMs = 0;
};

struct OutboundUdpRelay {
    uint32_t peerIpBe = 0;
    uint16_t remoteRtcPort = 0;
    uint16_t localRelayPort = 0;
    SOCKET localSock = INVALID_SOCKET;
    uint16_t browserPort = 0;
    uint64_t lastActiveMs = 0;
};

struct GatewayListener {
    uint32_t peerIpBe = 0;
    std::string peerIp;
    uint16_t listenPort = 0;
    SOCKET listenSock = INVALID_SOCKET;
};

struct GatewayConn {
    SOCKET browserSock = INVALID_SOCKET;
    uint32_t peerIpBe = 0;
    std::string peerIp;
    uint16_t gwPort = 0;
    int wgConnId = -1;
    bool headParsed = false;
    bool rewriteSdp = false;
    bool wgConnected = false;
    bool wgClosed = false;
    bool browserClosed = false;
    std::string reqBuf;
    std::string toWg;
    std::string toBrowser;
    std::string respAccum;
    uint64_t createdMs = 0;
};

struct SyncHttpReq {
    uint32_t peerIpBe = 0;
    uint16_t port = 0;
    std::string reqText;
    uint64_t deadlineMs = 0;
    int wgConnId = -1;
    std::string rawResp;
    bool done = false;
    bool ok = false;
    int status = 0;
    std::string body;
    std::mutex mu;
    std::condition_variable cv;
};

struct PendingCmd {
    enum class Type { EnsureGateway, SyncHttp, UpdateEndpoint, Stop };
    Type type;
    std::string peerIp;
    int peerIdx = -1;
    tailwg_endpoint_t endpoint{};
    std::shared_ptr<SyncHttpReq> http;
    uint16_t* portResult = nullptr;
    bool* doneFlag = nullptr;
    std::mutex* doneMu = nullptr;
    std::condition_variable* doneCv = nullptr;
};

} // namespace

struct Runtime::Impl : std::enable_shared_from_this<Runtime::Impl> {
    WgConfig cfg;
    WgRuntimeOptions opts;
    uint32_t localIpBe = 0;

    SOCKET udpSock = INVALID_SOCKET;
    SOCKET wakeSock = INVALID_SOCKET;
    uint16_t wakePort = 0;

    tailwg_engine_t* engine = nullptr;
    tailwg_net_t* net = nullptr;

    std::mutex workerMu;
    std::thread worker;
    std::atomic_bool stopping{false};
    std::atomic_bool dnsInFlight{false};
    uint64_t lastPollErrLogMs = 0;
    uint64_t lastHighWaterLogMs = 0;
    uint64_t lastUdpDropLogMs = 0;
    uint64_t lastHttpFailLogMs = 0;
    int lastDiscoveredCount = -1;

    ~Impl() {
        shutdown();
        if (net) {
            tailwg_net_destroy(net);
            net = nullptr;
        }
        if (engine) {
            tailwg_engine_destroy(engine);
            engine = nullptr;
        }
        if (wakeSock != INVALID_SOCKET) {
            closesocket(wakeSock);
            wakeSock = INVALID_SOCKET;
        }
        if (udpSock != INVALID_SOCKET) {
            closesocket(udpSock);
            udpSock = INVALID_SOCKET;
        }
        tailwg_zeroize(cfg.privateKey.data(), cfg.privateKey.size());
    }

    void shutdown() {
        stopping.store(true, std::memory_order_release);
        wake();
        std::thread toJoin;
        {
            std::lock_guard lock(workerMu);
            if (worker.joinable() && worker.get_id() != std::this_thread::get_id()) {
                toJoin = std::move(worker);
            }
        }
        if (toJoin.joinable()) toJoin.join();
    }

    // Thread-safe inbound HTTP client port -> peer identity registry
    mutable std::mutex registryMu;
    FlatMap<int, WgInboundPeer> inboundRegistry;

    // Thread-safe registered active WG TailRTC local UDP ports
    mutable std::mutex udpPortsMu;
    std::vector<uint16_t> registeredUdpPorts;

    // Thread-safe snapshot cache
    mutable std::mutex statusMu;
    WgStatusSnapshot statusCache;

    // Thread-safe gateway map for fast reads
    mutable std::mutex gwMapMu;
    FlatMap<std::string, uint16_t> gwPortMap;

    // Discovery cache
    std::mutex discoverMu;
    std::chrono::steady_clock::time_point lastDiscover{};
    std::vector<TailnetPeer> cachedPeers;

    // Command queue to event-loop thread
    std::mutex cmdMu;
    std::vector<PendingCmd> cmds;

    // Event-loop-owned state
    std::vector<InboundHttpBridge> inBridges;
    std::vector<InboundUdpFlow> inUdpFlows;
    std::vector<OutboundUdpRelay> outUdpRelays;
    std::vector<GatewayListener> gwListeners;
    std::vector<GatewayConn> gwConns;
    std::vector<std::shared_ptr<SyncHttpReq>> activeHttpReqs;
    uint64_t lastDnsResolveMs = 0;
    uint64_t lastStatusUpdateMs = 0;

    void wake() {
        if (wakeSock == INVALID_SOCKET || wakePort == 0) return;
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        dst.sin_port = htons(wakePort);
        char b = 1;
        sendto(wakeSock, &b, 1, 0, reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
    }

    static void onEngineSendUdp(void* ud, const tailwg_endpoint_t* dst, const uint8_t* data, size_t len) {
        auto* self = static_cast<Impl*>(ud);
        if (self->udpSock == INVALID_SOCKET || !dst || !dst->valid) return;
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = dst->ip_be;
        sin.sin_port = htons(dst->port);
        sendto(self->udpSock, reinterpret_cast<const char*>(data), static_cast<int>(len), 0,
               reinterpret_cast<sockaddr*>(&sin), sizeof(sin));
    }

    static void onEngineRecvIp(void* ud, int peerIdx, const uint8_t* ipPkt, size_t len) {
        (void)peerIdx;
        auto* self = static_cast<Impl*>(ud);
        if (self->net) {
            tailwg_net_input_ip(self->net, ipPkt, len, nowMs());
        }
    }

    static void onNetSendIp(void* ud, const uint8_t* ipPkt, size_t len, uint64_t now) {
        auto* self = static_cast<Impl*>(ud);
        if (self->engine) {
            tailwg_engine_send_ip(self->engine, ipPkt, len, now);
        }
    }

    bool isRtcPortAllowed(uint16_t port) const {
        std::lock_guard lock(udpPortsMu);
        return std::find(registeredUdpPorts.begin(), registeredUdpPorts.end(), port) != registeredUdpPorts.end();
    }

    std::string peerPubKeyForIp(uint32_t ipBe) const {
        char ipBuf[16]{};
        tailwg_format_ipv4(ipBe, ipBuf);
        for (const auto& p : cfg.peers) {
            for (const auto& cidrStr : p.allowedIps) {
                tailwg_cidr_t cidr{};
                if (tailwg_parse_cidr(cidrStr.c_str(), &cidr) == 0) {
                    uint32_t mask = (cidr.prefix_len == 0) ? 0u : (0xFFFFFFFFu << (32u - cidr.prefix_len));
                    if ((ntohl(ipBe) & mask) == (ntohl(cidr.ip_be) & mask)) {
                        return p.publicKey;
                    }
                }
            }
        }
        return {};
    }

    static void onNetUdpRecv(void* ud, uint32_t srcIpBe, uint16_t srcPort, uint16_t dstPort,
                             const uint8_t* data, size_t len) {
        auto* self = static_cast<Impl*>(ud);
        uint64_t now = nowMs();

        // 1. Check outbound WebRTC UDP relays first (browser <-> remote TailRTC).
        for (auto& r : self->outUdpRelays) {
            if (r.localRelayPort == dstPort && r.peerIpBe == srcIpBe && r.remoteRtcPort == srcPort) {
                if (r.browserPort != 0 && r.localSock != INVALID_SOCKET) {
                    sockaddr_in sin{};
                    sin.sin_family = AF_INET;
                    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                    sin.sin_port = htons(r.browserPort);
                    sendto(r.localSock, reinterpret_cast<const char*>(data), static_cast<int>(len), 0,
                           reinterpret_cast<sockaddr*>(&sin), sizeof(sin));
                    r.lastActiveMs = now;
                }
                return;
            }
        }

        // 2. Inbound host WebRTC UDP forwarding — ONLY to registered active Session ports.
        if (!self->isRtcPortAllowed(dstPort)) return;

        InboundUdpFlow* flow = nullptr;
        for (auto& f : self->inUdpFlows) {
            if (f.peerIpBe == srcIpBe && f.peerSrcPort == srcPort && f.rtcLocalPort == dstPort) {
                flow = &f;
                break;
            }
        }
        if (!flow) {
            if (self->inUdpFlows.size() >= 64) {
                if (self->lastUdpDropLogMs == 0 || (now - self->lastUdpDropLogMs) >= 10000ULL) {
                    self->lastUdpDropLogMs = now;
                    log::warn("wg", "inUdpFlows limit (64) reached; dropping inbound UDP packet");
                }
                return;
            }
            uint16_t tmpPort = 0;
            SOCKET ls = createLoopbackUdpSocket(tmpPort);
            if (ls == INVALID_SOCKET) return;
            self->inUdpFlows.push_back(InboundUdpFlow{srcIpBe, srcPort, dstPort, ls, now});
            flow = &self->inUdpFlows.back();
        }
        flow->lastActiveMs = now;
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = htons(dstPort);
        sendto(flow->localSock, reinterpret_cast<const char*>(data), static_cast<int>(len), 0,
               reinterpret_cast<sockaddr*>(&sin), sizeof(sin));
    }

    static void onNetTcpAccept(void* ud, int connId, uint32_t remoteIpBe, uint16_t remotePort, uint16_t localPort) {
        (void)remotePort;
        auto* self = static_cast<Impl*>(ud);
        if (self->opts.localHttpTargetPort == 0 || localPort != self->cfg.httpPort) {
            tailwg_net_tcp_abort(self->net, connId, nowMs());
            return;
        }
        SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (ls == INVALID_SOCKET) {
            tailwg_net_tcp_abort(self->net, connId, nowMs());
            return;
        }
        sockaddr_in bindAddr{};
        bindAddr.sin_family = AF_INET;
        bindAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bindAddr.sin_port = 0;
        if (bind(ls, reinterpret_cast<sockaddr*>(&bindAddr), sizeof(bindAddr)) != 0 ||
            !setNonBlocking(ls)) {
            closesocket(ls);
            tailwg_net_tcp_abort(self->net, connId, nowMs());
            return;
        }
        int blen = sizeof(bindAddr);
        if (getsockname(ls, reinterpret_cast<sockaddr*>(&bindAddr), &blen) != 0) {
            closesocket(ls);
            tailwg_net_tcp_abort(self->net, connId, nowMs());
            return;
        }
        uint16_t clientPort = ntohs(bindAddr.sin_port);
        {
            // Register identity BEFORE connect() so HostAuth never races the first packet.
            std::lock_guard lock(self->registryMu);
            self->inboundRegistry[int(clientPort)] = WgInboundPeer{
                ipToStr(remoteIpBe),
                self->peerPubKeyForIp(remoteIpBe),
            };
        }
        sockaddr_in target{};
        target.sin_family = AF_INET;
        target.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        target.sin_port = htons(self->opts.localHttpTargetPort);
        int rc = connect(ls, reinterpret_cast<sockaddr*>(&target), sizeof(target));
        bool connected = (rc == 0);
        if (rc != 0 && WSAGetLastError() != WSAEWOULDBLOCK) {
            std::lock_guard lock(self->registryMu);
            self->inboundRegistry.erase(int(clientPort));
            closesocket(ls);
            tailwg_net_tcp_abort(self->net, connId, nowMs());
            return;
        }
        InboundHttpBridge br;
        br.wgConnId = connId;
        br.localSock = ls;
        br.localClientPort = clientPort;
        br.localConnected = connected;
        self->inBridges.push_back(std::move(br));
    }

    static void onNetTcpEvent(void* ud, int connId, uint32_t events) {
        auto* self = static_cast<Impl*>(ud);
        uint64_t now = nowMs();

                // Check inbound bridges
        for (auto& br : self->inBridges) {
            if (br.wgConnId == connId) {
                if (events & TAILWG_TCP_EVT_READABLE) {
                    uint8_t buf[16384];
                    for (;;) {
                        int n = tailwg_net_tcp_recv(self->net, connId, buf, sizeof(buf), now);
                        if (n > 0) {
                            br.toLocal.append(reinterpret_cast<char*>(buf), static_cast<size_t>(n));
                        } else if (n == 0) {
                            br.wgClosed = true;
                            break;
                        } else if (n == -1) {
                            br.wgClosed = true;
                            br.wgConnId = -1;
                            break;
                        } else {
                            break;
                        }
                    }
                }
                if ((events & TAILWG_TCP_EVT_ERROR) ||
                    ((events & TAILWG_TCP_EVT_CLOSED) && !(events & TAILWG_TCP_EVT_READABLE))) {
                    br.wgClosed = true;
                    br.wgConnId = -1;
                } else if (events & TAILWG_TCP_EVT_CLOSED) {
                    br.wgClosed = true;
                }
                return;
            }
        }

        // Check outbound gateway connections
        for (auto& gc : self->gwConns) {
            if (gc.wgConnId == connId) {
                if (events & TAILWG_TCP_EVT_CONNECTED) {
                    gc.wgConnected = true;
                }
                if (events & TAILWG_TCP_EVT_READABLE) {
                    uint8_t buf[16384];
                    for (;;) {
                        int n = tailwg_net_tcp_recv(self->net, connId, buf, sizeof(buf), now);
                        if (n > 0) {
                            if (gc.rewriteSdp) {
                                gc.respAccum.append(reinterpret_cast<char*>(buf), static_cast<size_t>(n));
                            } else {
                                gc.toBrowser.append(reinterpret_cast<char*>(buf), static_cast<size_t>(n));
                            }
                        } else if (n == 0) {
                            gc.wgClosed = true;
                            break;
                        } else if (n == -1) {
                            gc.wgClosed = true;
                            gc.wgConnId = -1;
                            break;
                        } else {
                            break;
                        }
                    }
                }
                if ((events & TAILWG_TCP_EVT_ERROR) ||
                    ((events & TAILWG_TCP_EVT_CLOSED) && !(events & TAILWG_TCP_EVT_READABLE))) {
                    gc.wgClosed = true;
                    gc.wgConnId = -1;
                } else if (events & TAILWG_TCP_EVT_CLOSED) {
                    gc.wgClosed = true;
                }
                return;
            }
        }

        // Check sync HTTP discovery requests
        for (auto& req : self->activeHttpReqs) {
            if (req->wgConnId == connId) {
                if (events & TAILWG_TCP_EVT_CONNECTED) {
                    int n = tailwg_net_tcp_send(self->net, connId,
                                                reinterpret_cast<const uint8_t*>(req->reqText.data()),
                                                req->reqText.size(), now);
                    if (n > 0) req->reqText.erase(0, static_cast<size_t>(n));
                }
                if (events & TAILWG_TCP_EVT_WRITABLE) {
                    if (!req->reqText.empty()) {
                        int n = tailwg_net_tcp_send(self->net, connId,
                                                    reinterpret_cast<const uint8_t*>(req->reqText.data()),
                                                    req->reqText.size(), now);
                        if (n > 0) req->reqText.erase(0, static_cast<size_t>(n));
                    }
                }
                if (events & TAILWG_TCP_EVT_READABLE) {
                    uint8_t buf[8192];
                    for (;;) {
                        int n = tailwg_net_tcp_recv(self->net, connId, buf, sizeof(buf), now);
                        if (n > 0) {
                            req->rawResp.append(reinterpret_cast<char*>(buf), static_cast<size_t>(n));
                        } else if (n == 0) {
                            req->done = true;
                            break;
                        } else if (n == -1) {
                            req->wgConnId = -1;
                            req->done = true;
                            break;
                        } else {
                            break;
                        }
                    }
                }
                if ((events & TAILWG_TCP_EVT_ERROR) ||
                    ((events & TAILWG_TCP_EVT_CLOSED) && !(events & TAILWG_TCP_EVT_READABLE))) {
                    req->wgConnId = -1;
                    req->done = true;
                } else if (events & TAILWG_TCP_EVT_CLOSED) {
                    req->done = true;
                }
                return;
            }
        }
    }

    uint16_t ensureGatewayOnLoop(const std::string& peerIp) {
        uint32_t ipBe = strToIp(peerIp);
        if (ipBe == 0) return 0;
        for (const auto& gw : gwListeners) {
            if (gw.peerIpBe == ipBe) return gw.listenPort;
        }
        uint16_t port = 0;
        SOCKET s = createLoopbackTcpListener(port);
        if (s == INVALID_SOCKET) return 0;
        gwListeners.push_back(GatewayListener{ipBe, peerIp, port, s});
        std::lock_guard lock(gwMapMu);
        gwPortMap[peerIp] = port;
        return port;
    }

    uint16_t ensureUdpRelayOnLoop(uint32_t peerIpBe, uint16_t remoteRtcPort) {
        uint64_t now = nowMs();
        for (auto& r : outUdpRelays) {
            if (r.peerIpBe == peerIpBe && r.remoteRtcPort == remoteRtcPort) {
                r.lastActiveMs = now;
                return r.localRelayPort;
            }
        }
        uint16_t relayPort = 0;
        SOCKET s = createLoopbackUdpSocket(relayPort);
        if (s == INVALID_SOCKET) return 0;
        outUdpRelays.push_back(OutboundUdpRelay{peerIpBe, remoteRtcPort, relayPort, s, 0, now});
        return relayPort;
    }

    void resolveAllEndpoints() {
        struct DnsJob {
            int peerIdx = -1;
            std::string host;
            uint16_t port = 0;
        };
        std::vector<DnsJob> dnsJobs;
        for (size_t i = 0; i < cfg.peers.size(); ++i) {
            const auto& p = cfg.peers[i];
            if (p.endpoint.empty()) continue;
            char host[128]{};
            uint16_t port = 0;
            if (tailwg_parse_endpoint_literal(p.endpoint.c_str(), host, sizeof(host), &port) != 0) continue;
            uint32_t lit = 0;
            if (tailwg_parse_ipv4(host, &lit) == 0) {
                tailwg_endpoint_t ep{};
                ep.ip_be = lit;
                ep.port = port;
                ep.valid = 1;
                tailwg_engine_set_peer_endpoint(engine, static_cast<int>(i), &ep);
            } else {
                dnsJobs.push_back({static_cast<int>(i), host, port});
            }
        }
        lastDnsResolveMs = nowMs();
        if (dnsJobs.empty() || stopping.load(std::memory_order_acquire)) return;
        bool expected = false;
        if (!dnsInFlight.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) return;
        std::weak_ptr<Impl> weakSelf = weak_from_this();
        std::thread([weakSelf, jobs = std::move(dnsJobs)] {
            struct ClearFlag {
                std::weak_ptr<Impl> w;
                ~ClearFlag() {
                    if (auto s = w.lock()) s->dnsInFlight.store(false, std::memory_order_release);
                }
            } guard{weakSelf};
            for (const auto& j : jobs) {
                auto self = weakSelf.lock();
                if (!self || self->stopping.load(std::memory_order_acquire)) return;
                const uint64_t t0 = nowMs();
                tailwg_endpoint_t ep{};
                const bool ok = resolveIPv4Endpoint(j.host, j.port, ep);
                const uint64_t elapsed = nowMs() - t0;
                if (!ok) {
                    log::warn("wg", "DNS resolve failed for peer[" + std::to_string(j.peerIdx) + "] " +
                                        j.host + ":" + std::to_string(j.port) + " (" + std::to_string(elapsed) + "ms)");
                    continue;
                }
                if (elapsed >= 500ULL) {
                    log::warn("wg", "DNS resolve slow for peer[" + std::to_string(j.peerIdx) + "] " +
                                        j.host + ":" + std::to_string(j.port) + " (" + std::to_string(elapsed) + "ms)");
                }
                self = weakSelf.lock();
                if (!self || self->stopping.load(std::memory_order_acquire)) return;
                {
                    std::lock_guard lock(self->cmdMu);
                    PendingCmd cmd{};
                    cmd.type = PendingCmd::Type::UpdateEndpoint;
                    cmd.peerIdx = j.peerIdx;
                    cmd.endpoint = ep;
                    self->cmds.push_back(std::move(cmd));
                }
                self->wake();
            }
        }).detach();
    }

    void updateStatusCache() {
        WgStatusSnapshot snap;
        snap.enabled = cfg.enabled;
        snap.listening = (udpSock != INVALID_SOCKET);
        snap.address = cfg.address;
        snap.localIp = cfg.localIp();
        snap.listenPort = cfg.listenPort;
        snap.httpPort = cfg.httpPort;
        snap.publicKey = cfg.publicKey;
        FlatMap<std::string, uint16_t> mapCopy;
        {
            std::lock_guard lock(gwMapMu);
            mapCopy = gwPortMap;
        }
        for (size_t i = 0; i < cfg.peers.size(); ++i) {
            const auto& p = cfg.peers[i];
            WgPeerStatusRow row;
            row.name = p.name;
            row.publicKey = p.publicKey;
            row.endpoint = p.endpoint;
            row.allowedIps = p.allowedIps;
            tailwg_peer_status_t st{};
            if (engine && tailwg_engine_get_peer_status(engine, static_cast<int>(i), &st) == 0) {
                row.connected = st.has_session != 0;
                row.lastHandshakeMs = st.last_handshake_ms;
                row.rxBytes = st.rx_bytes;
                row.txBytes = st.tx_bytes;
                if (row.endpoint.empty() && st.active_endpoint.valid) {
                    row.endpoint = ipToStr(st.active_endpoint.ip_be) + ":" + std::to_string(st.active_endpoint.port);
                }
            }
            auto targets = extractPeerTargetIps(p);
            if (!targets.empty()) {
                row.targetIp = targets.front();
                if (auto it = mapCopy.find(row.targetIp); it != mapCopy.end() && it->second > 0) {
                    row.gatewayUrl = "http://127.0.0.1:" + std::to_string(it->second);
                }
            }
            snap.peers.push_back(std::move(row));
        }
        std::lock_guard lock(statusMu);
        statusCache = std::move(snap);
        lastStatusUpdateMs = nowMs();
    }

    void processCommands() {
        std::vector<PendingCmd> batch;
        {
            std::lock_guard lock(cmdMu);
            batch.swap(cmds);
        }
        uint64_t now = nowMs();
        for (auto& c : batch) {
            if (c.type == PendingCmd::Type::EnsureGateway) {
                uint16_t port = ensureGatewayOnLoop(c.peerIp);
                std::lock_guard lk(*c.doneMu);
                *c.portResult = port;
                *c.doneFlag = true;
                c.doneCv->notify_one();
            } else if (c.type == PendingCmd::Type::SyncHttp) {
                auto req = c.http;
                req->wgConnId = tailwg_net_tcp_connect(net, req->peerIpBe, req->port, now);
                if (req->wgConnId < 0) {
                    std::lock_guard lk(req->mu);
                    req->done = true;
                    req->ok = false;
                    req->cv.notify_one();
                } else {
                    activeHttpReqs.push_back(std::move(req));
                }
            } else if (c.type == PendingCmd::Type::UpdateEndpoint) {
                if (engine && c.peerIdx >= 0 && c.endpoint.valid) {
                    tailwg_engine_set_peer_endpoint(engine, c.peerIdx, &c.endpoint);
                }
            } else if (c.type == PendingCmd::Type::Stop) {
                stopping.store(true, std::memory_order_release);
            }
        }
    }

    void cancelPendingCommands() {
        std::vector<PendingCmd> batch;
        {
            std::lock_guard lock(cmdMu);
            batch.swap(cmds);
        }
        for (auto& c : batch) {
            if (c.type == PendingCmd::Type::EnsureGateway && c.doneMu && c.doneFlag && c.portResult && c.doneCv) {
                std::lock_guard lk(*c.doneMu);
                *c.portResult = 0;
                *c.doneFlag = true;
                c.doneCv->notify_one();
            } else if (c.type == PendingCmd::Type::SyncHttp && c.http) {
                std::lock_guard lk(c.http->mu);
                c.http->ok = false;
                c.http->done = true;
                c.http->cv.notify_one();
            }
        }
    }

    void run() {
        resolveAllEndpoints();
        updateStatusCache();

        while (!stopping.load(std::memory_order_acquire)) {
            processCommands();
            if (stopping.load(std::memory_order_acquire)) break;

            uint64_t now = nowMs();
            if (lastDnsResolveMs == 0 || (now - lastDnsResolveMs) >= 30000ULL) {
                resolveAllEndpoints();
            }

            std::vector<WSAPOLLFD> pfds;
            pfds.reserve(2 + gwListeners.size() + gwConns.size() + inBridges.size() + inUdpFlows.size() + outUdpRelays.size());

            auto addFd = [&](SOCKET s, SHORT events) {
                WSAPOLLFD fd{};
                fd.fd = s;
                fd.events = events;
                pfds.push_back(fd);
            };

            size_t idxUdp = pfds.size();
            addFd(udpSock, POLLIN);
            size_t idxWake = pfds.size();
            addFd(wakeSock, POLLIN);

            size_t idxGwListen = pfds.size();
            size_t nGwListen = gwListeners.size();
            for (size_t i = 0; i < nGwListen; ++i) addFd(gwListeners[i].listenSock, POLLIN);

            size_t nInBr = inBridges.size();
            std::vector<size_t> inBrPollIdx(nInBr, SIZE_MAX);
            for (size_t i = 0; i < nInBr; ++i) {
                const auto& br = inBridges[i];
                SHORT ev = 0;
                if (!br.localConnected) ev |= POLLOUT;
                else {
                    if (!br.localClosed) ev |= POLLIN;
                    if (!br.toLocal.empty()) ev |= POLLOUT;
                }
                if (ev != 0) {
                    inBrPollIdx[i] = pfds.size();
                    addFd(br.localSock, ev);
                }
            }

            size_t nGwConn = gwConns.size();
            std::vector<size_t> gwConnPollIdx(nGwConn, SIZE_MAX);
            for (size_t i = 0; i < nGwConn; ++i) {
                const auto& gc = gwConns[i];
                SHORT ev = 0;
                if (!gc.browserClosed) ev |= POLLIN;
                if (!gc.toBrowser.empty()) ev |= POLLOUT;
                if (ev != 0) {
                    gwConnPollIdx[i] = pfds.size();
                    addFd(gc.browserSock, ev);
                }
            }

            size_t idxInUdp = pfds.size();
            size_t nInUdp = inUdpFlows.size();
            for (size_t i = 0; i < nInUdp; ++i) addFd(inUdpFlows[i].localSock, POLLIN);

            size_t idxOutUdp = pfds.size();
            size_t nOutUdp = outUdpRelays.size();
            for (size_t i = 0; i < nOutUdp; ++i) addFd(outUdpRelays[i].localSock, POLLIN);

            int pollRc = WSAPoll(pfds.data(), static_cast<ULONG>(pfds.size()), 5);
            now = nowMs();
            if (pollRc == SOCKET_ERROR) {
                int wsaErr = WSAGetLastError();
                if (lastPollErrLogMs == 0 || (now - lastPollErrLogMs) >= 10000ULL) {
                    lastPollErrLogMs = now;
                    log::warn("wg", "WSAPoll failed: err=" + std::to_string(wsaErr) +
                                        " fds=" + std::to_string(pfds.size()));
                }
                Sleep(5);
                continue;
            }
            if ((nInBr >= 32 || nGwConn >= 32 || activeHttpReqs.size() >= 16) &&
                (lastHighWaterLogMs == 0 || (now - lastHighWaterLogMs) >= 10000ULL)) {
                lastHighWaterLogMs = now;
                log::warn("wg", "high connection counts: inBridges=" + std::to_string(nInBr) +
                                    " gwConns=" + std::to_string(nGwConn) +
                                    " activeHttp=" + std::to_string(activeHttpReqs.size()) +
                                    " inUdp=" + std::to_string(nInUdp) +
                                    " outUdp=" + std::to_string(nOutUdp));
            }

            // Drain wake socket
            if (pfds[idxWake].revents & POLLIN) {
                char dump[64];
                sockaddr_in from{};
                int flen = sizeof(from);
                while (recvfrom(wakeSock, dump, sizeof(dump), 0, reinterpret_cast<sockaddr*>(&from), &flen) > 0) {}
            }

            // Drain external WG UDP socket
            if (pfds[idxUdp].revents & POLLIN) {
                uint8_t buf[2200];
                for (;;) {
                    sockaddr_in from{};
                    int flen = sizeof(from);
                    int n = recvfrom(udpSock, reinterpret_cast<char*>(buf), sizeof(buf), 0,
                                     reinterpret_cast<sockaddr*>(&from), &flen);
                    if (n <= 0) break;
                    tailwg_endpoint_t src{from.sin_addr.s_addr, ntohs(from.sin_port), 1};
                    tailwg_engine_receive_udp(engine, buf, static_cast<size_t>(n), &src, now);
                }
            }

            // Accept new local browser connections on gateways
            for (size_t i = 0; i < nGwListen; ++i) {
                if (!(pfds[idxGwListen + i].revents & POLLIN)) continue;
                for (;;) {
                    sockaddr_in from{};
                    int flen = sizeof(from);
                    SOCKET cli = accept(gwListeners[i].listenSock, reinterpret_cast<sockaddr*>(&from), &flen);
                    if (cli == INVALID_SOCKET) break;
                    setNonBlocking(cli);
                    GatewayConn gc;
                    gc.browserSock = cli;
                    gc.peerIpBe = gwListeners[i].peerIpBe;
                    gc.peerIp = gwListeners[i].peerIp;
                    gc.gwPort = gwListeners[i].listenPort;
                    gc.createdMs = now;
                    gwConns.push_back(std::move(gc));
                }
            }

            // Pump inbound HTTP bridges
            for (size_t i = 0; i < inBridges.size(); ++i) {
                auto& br = inBridges[i];
                SHORT rev = (i < nInBr && inBrPollIdx[i] != SIZE_MAX) ? pfds[inBrPollIdx[i]].revents : 0;
                if (!br.localConnected && (rev & (POLLOUT | POLLERR | POLLHUP))) {
                    int err = 0;
                    int elen = sizeof(err);
                    getsockopt(br.localSock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &elen);
                    if (err == 0 && !(rev & POLLERR)) {
                        br.localConnected = true;
                    } else {
                        br.localClosed = true;
                    }
                }
                if (br.localConnected && (rev & (POLLIN | POLLHUP | POLLERR)) && !br.localClosed) {
                    char buf[16384];
                    for (;;) {
                        int n = recv(br.localSock, buf, sizeof(buf), 0);
                        if (n > 0) {
                            br.toWg.append(buf, static_cast<size_t>(n));
                        } else if (n == 0) {
                            br.localClosed = true;
                            break;
                        } else {
                            if (WSAGetLastError() != WSAEWOULDBLOCK) br.localClosed = true;
                            break;
                        }
                    }
                }
                if (br.localConnected && !br.toLocal.empty()) {
                    int n = send(br.localSock, br.toLocal.data(), static_cast<int>(br.toLocal.size()), 0);
                    if (n > 0) br.toLocal.erase(0, static_cast<size_t>(n));
                    else if (n < 0 && WSAGetLastError() != WSAEWOULDBLOCK) br.localClosed = true;
                }
                if (!br.toWg.empty() && br.wgConnId >= 0) {
                    int n = tailwg_net_tcp_send(net, br.wgConnId,
                                                reinterpret_cast<const uint8_t*>(br.toWg.data()),
                                                br.toWg.size(), now);
                    if (n > 0) br.toWg.erase(0, static_cast<size_t>(n));
                }
                if (br.localClosed && br.toWg.empty() && br.wgConnId >= 0) {
                    tailwg_net_tcp_close(net, br.wgConnId, now);
                    br.wgConnId = -1;
                }
                if (br.wgClosed && br.toLocal.empty()) {
                    ::shutdown(br.localSock, SD_SEND);
                    br.localClosed = true;
                }
            }
            for (auto it = inBridges.begin(); it != inBridges.end();) {
                bool done = (it->localClosed && it->toWg.empty() && it->wgConnId < 0) ||
                            (it->wgClosed && it->toLocal.empty());
                if (done) {
                    if (it->wgConnId >= 0) tailwg_net_tcp_close(net, it->wgConnId, now);
                    if (it->localSock != INVALID_SOCKET) closesocket(it->localSock);
                    std::lock_guard lock(registryMu);
                    inboundRegistry.erase(int(it->localClientPort));
                    it = inBridges.erase(it);
                } else {
                    ++it;
                }
            }

            // Pump outbound browser gateway connections
            for (size_t i = 0; i < gwConns.size(); ++i) {
                auto& gc = gwConns[i];
                SHORT rev = (i < nGwConn && gwConnPollIdx[i] != SIZE_MAX) ? pfds[gwConnPollIdx[i]].revents : 0;
                if ((rev & (POLLIN | POLLHUP)) && !gc.browserClosed) {
                    char buf[16384];
                    for (;;) {
                        int n = recv(gc.browserSock, buf, sizeof(buf), 0);
                        if (n > 0) {
                            if (!gc.headParsed) gc.reqBuf.append(buf, static_cast<size_t>(n));
                            else gc.toWg.append(buf, static_cast<size_t>(n));
                        } else if (n == 0) {
                            gc.browserClosed = true;
                            break;
                        } else {
                            if (WSAGetLastError() != WSAEWOULDBLOCK) gc.browserClosed = true;
                            break;
                        }
                    }
                }

                if (!gc.headParsed && gc.reqBuf.size() > 65536) {
                    std::string resp = "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
                    gc.toBrowser += resp;
                    gc.browserClosed = true;
                    gc.headParsed = true;
                } else if (!gc.headParsed) {
                    auto head = parseHttpRequestHead(gc.reqBuf);
                    if (head.complete) {
                        gc.headParsed = true;
                        std::string expectedOrigin = "http://127.0.0.1:" + std::to_string(gc.gwPort);
                        if (!head.valid) {
                            gc.toBrowser = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
                            gc.browserClosed = true;
                        } else if (head.method != "GET" && head.method != "HEAD" &&
                                   !head.origin.empty() && toLowerCopy(head.origin) != toLowerCopy(expectedOrigin)) {
                            gc.toBrowser = "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
                            gc.browserClosed = true;
                        } else {
                            gc.rewriteSdp = shouldRewriteOfferPath(head.method, head.target);
                            std::string targetAuth = gc.peerIp + ":" + std::to_string(cfg.httpPort);
                            std::string bodyPrefix = gc.reqBuf.substr(head.bodyOffset);
                            gc.reqBuf.clear();
                            gc.toWg = buildRewrittenRequest(head, targetAuth, bodyPrefix);
                            gc.wgConnId = tailwg_net_tcp_connect(net, gc.peerIpBe, cfg.httpPort, now);
                            if (gc.wgConnId < 0) {
                                gc.toBrowser = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
                                gc.browserClosed = true;
                            }
                        }
                    }
                }

                if (gc.wgConnected && !gc.toWg.empty() && gc.wgConnId >= 0) {
                    int n = tailwg_net_tcp_send(net, gc.wgConnId,
                                                reinterpret_cast<const uint8_t*>(gc.toWg.data()),
                                                gc.toWg.size(), now);
                    if (n > 0) gc.toWg.erase(0, static_cast<size_t>(n));
                }

                // Rewrite SDP answer once remote host finishes responding to POST /api/offer.
                if (gc.rewriteSdp && (gc.wgClosed || isHttpResponseComplete(gc.respAccum))) {
                    gc.rewriteSdp = false;
                    if (!gc.wgClosed && gc.wgConnId >= 0) {
                        tailwg_net_tcp_close(net, gc.wgConnId, now);
                        gc.wgConnId = -1;
                        gc.wgClosed = true;
                    }
                    int status = 0;
                    std::string rawHdrs, rawBody;
                    bool parsed = parseHttpResponse(gc.respAccum, status, rawHdrs, rawBody);
                    if (parsed) {
                        std::string body = decodeChunkedIfNeeded(rawHdrs, rawBody);
                        if (status == 200) {
                            auto doc = JsonDoc::parse(body);
                            if (doc.isObject() && doc["sdp"].isString()) {
                                std::string sdp = doc.root().str("sdp");
                                std::string remoteIp, rewrittenSdp;
                                uint16_t remotePort = 0;
                                if (extractRemoteCandidate(sdp, remoteIp, remotePort)) {
                                    uint16_t relayPort = ensureUdpRelayOnLoop(gc.peerIpBe, remotePort);
                                    if (relayPort > 0 &&
                                        rewriteAnswerSdpForGateway(sdp, remoteIp, remotePort,
                                                                   "127.0.0.1", relayPort, rewrittenSdp)) {
                                        auto outDoc = MutJsonDoc::object();
                                        doc.root().forEachObject([&](std::string_view k, JsonVal v) {
                                            std::string key(k);
                                            if (k == "sdp") {
                                                outDoc.root().set("sdp", rewrittenSdp);
                                            } else if (v.isString()) {
                                                outDoc.root().set(key.c_str(), v.str());
                                            } else if (v.isBool()) {
                                                outDoc.root().set(key.c_str(), v.boolean());
                                            } else if (v.isInt()) {
                                                outDoc.root().set(key.c_str(), v.i64());
                                            }
                                        });
                                        body = outDoc.dump();
                                    }
                                }
                            }
                        }
                        gc.toBrowser = "HTTP/1.1 " + std::to_string(status) + " OK\r\n" +
                                       replaceContentLengthAndConnectionClose(rawHdrs, body.size()) +
                                       "\r\n" + body;
                    } else {
                        gc.toBrowser = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
                    }
                    gc.respAccum.clear();
                }

                if (!gc.toBrowser.empty()) {
                    int n = send(gc.browserSock, gc.toBrowser.data(), static_cast<int>(gc.toBrowser.size()), 0);
                    if (n > 0) gc.toBrowser.erase(0, static_cast<size_t>(n));
                    else if (n < 0 && WSAGetLastError() != WSAEWOULDBLOCK) {
                        gc.toBrowser.clear();
                        gc.browserClosed = true;
                    }
                }
            }
            for (auto it = gwConns.begin(); it != gwConns.end();) {
                bool timeout = now >= it->createdMs && (now - it->createdMs) >= 120000ULL && it->toBrowser.empty() && it->toWg.empty();
                bool done = timeout ||
                            (it->wgClosed && !it->rewriteSdp && it->toBrowser.empty()) ||
                            (it->browserClosed && it->toBrowser.empty() && it->wgConnId < 0);
                if (done) {
                    if (timeout) {
                        log::warn("wg", "gateway connection timed out after 120s for peer " + it->peerIp);
                    }
                    if (it->wgConnId >= 0) tailwg_net_tcp_close(net, it->wgConnId, now);
                    if (it->browserSock != INVALID_SOCKET) closesocket(it->browserSock);
                    it = gwConns.erase(it);
                } else {
                    ++it;
                }
            }

            // Pump inbound host WebRTC UDP return packets (local TailRTC -> WG peer)
            for (size_t i = 0; i < nInUdp; ++i) {
                if (!(pfds[idxInUdp + i].revents & POLLIN)) continue;
                auto& f = inUdpFlows[i];
                uint8_t buf[1600];
                for (;;) {
                    sockaddr_in from{};
                    int flen = sizeof(from);
                    int n = recvfrom(f.localSock, reinterpret_cast<char*>(buf), sizeof(buf), 0,
                                     reinterpret_cast<sockaddr*>(&from), &flen);
                    if (n <= 0) break;
                    f.lastActiveMs = now;
                    if (isRtcPortAllowed(f.rtcLocalPort)) {
                        tailwg_net_send_udp(net, f.rtcLocalPort, f.peerIpBe, f.peerSrcPort, buf, static_cast<size_t>(n), now);
                    }
                }
            }
            for (auto it = inUdpFlows.begin(); it != inUdpFlows.end();) {
                if (!isRtcPortAllowed(it->rtcLocalPort) || (now >= it->lastActiveMs && (now - it->lastActiveMs) >= 60000ULL)) {
                    closesocket(it->localSock);
                    it = inUdpFlows.erase(it);
                } else {
                    ++it;
                }
            }

            // Pump outbound browser WebRTC UDP relay packets (browser -> WG remote TailRTC)
            for (size_t i = 0; i < nOutUdp; ++i) {
                if (!(pfds[idxOutUdp + i].revents & POLLIN)) continue;
                auto& r = outUdpRelays[i];
                uint8_t buf[1600];
                for (;;) {
                    sockaddr_in from{};
                    int flen = sizeof(from);
                    int n = recvfrom(r.localSock, reinterpret_cast<char*>(buf), sizeof(buf), 0,
                                     reinterpret_cast<sockaddr*>(&from), &flen);
                    if (n <= 0) break;
                    if (from.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) continue;
                    r.browserPort = ntohs(from.sin_port);
                    r.lastActiveMs = now;
                    tailwg_net_send_udp(net, r.localRelayPort, r.peerIpBe, r.remoteRtcPort, buf, static_cast<size_t>(n), now);
                }
            }
            for (auto it = outUdpRelays.begin(); it != outUdpRelays.end();) {
                if (now >= it->lastActiveMs && (now - it->lastActiveMs) >= 300000ULL) {
                    closesocket(it->localSock);
                    it = outUdpRelays.erase(it);
                } else {
                    ++it;
                }
            }

            // Finish sync HTTP requests
            for (auto it = activeHttpReqs.begin(); it != activeHttpReqs.end();) {
                auto& req = *it;
                bool expired = (now >= req->deadlineMs);
                bool bodyDone = !req->rawResp.empty() && isHttpResponseComplete(req->rawResp);
                if (req->done || bodyDone || expired) {
                    if (req->wgConnId >= 0) {
                        if (bodyDone) tailwg_net_tcp_close(net, req->wgConnId, now);
                        else tailwg_net_tcp_abort(net, req->wgConnId, now);
                        req->wgConnId = -1;
                    }
                    int status = 0;
                    std::string hdrs, body;
                    bool parsed = !req->rawResp.empty() && parseHttpResponse(req->rawResp, status, hdrs, body);
                    {
                        std::lock_guard lk(req->mu);
                        if (parsed) {
                            req->ok = true;
                            req->status = status;
                            req->body = decodeChunkedIfNeeded(hdrs, body);
                        } else {
                            req->ok = false;
                        }
                        req->done = true;
                        req->cv.notify_one();
                    }
                    it = activeHttpReqs.erase(it);
                } else {
                    ++it;
                }
            }

            now = nowMs();
            tailwg_net_tick(net, now);
            tailwg_engine_tick(engine, now);

            if (now >= lastStatusUpdateMs && (now - lastStatusUpdateMs) >= 1000ULL) {
                updateStatusCache();
            }
        }

        // Cleanup all loop-owned sockets
        for (auto& br : inBridges) if (br.localSock != INVALID_SOCKET) closesocket(br.localSock);
        inBridges.clear();
        for (auto& gc : gwConns) if (gc.browserSock != INVALID_SOCKET) closesocket(gc.browserSock);
        gwConns.clear();
        for (auto& gw : gwListeners) if (gw.listenSock != INVALID_SOCKET) closesocket(gw.listenSock);
        gwListeners.clear();
        for (auto& f : inUdpFlows) closesocket(f.localSock);
        inUdpFlows.clear();
        for (auto& r : outUdpRelays) closesocket(r.localSock);
        outUdpRelays.clear();
        for (auto& req : activeHttpReqs) {
            std::lock_guard lk(req->mu);
            req->ok = false;
            req->done = true;
            req->cv.notify_one();
        }
        activeHttpReqs.clear();
        cancelPendingCommands();
    }
};

Runtime::Runtime() = default;
Runtime::~Runtime() { stop(); }

std::shared_ptr<Runtime::Impl> Runtime::acquireImpl() const {
    std::lock_guard lock(implMu_);
    return impl_;
}

bool Runtime::start(const WgConfig& cfg, const WgRuntimeOptions& opts, std::string* err) {
    stop();
    tailwg_config_t rawCfg{};
    if (!toTailwgConfig(cfg, rawCfg, err)) {
        log::error("wg", std::string("config validation failed: ") + (err && !err->empty() ? *err : "invalid"));
        return false;
    }

    auto impl = std::make_shared<Impl>();
    impl->cfg = cfg;
    impl->opts = opts;
    impl->localIpBe = rawCfg.local_ip_be;

    SOCKET udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (udp == INVALID_SOCKET) {
        tailwg_zeroize(&rawCfg, sizeof(rawCfg));
        if (err) *err = "Could not create WireGuard UDP socket";
        log::error("wg", "socket(UDP) failed: wsa=" + std::to_string(WSAGetLastError()));
        return false;
    }
    int bufSize = 2 * 1024 * 1024;
    setsockopt(udp, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<char*>(&bufSize), sizeof(bufSize));
    setsockopt(udp, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<char*>(&bufSize), sizeof(bufSize));
    sockaddr_in bindAddr{};
    bindAddr.sin_family = AF_INET;
    bindAddr.sin_addr.s_addr = opts.loopbackOnly ? htonl(INADDR_LOOPBACK) : htonl(INADDR_ANY);
    bindAddr.sin_port = htons(cfg.listenPort);
    if (bind(udp, reinterpret_cast<sockaddr*>(&bindAddr), sizeof(bindAddr)) != 0 ||
        !setNonBlocking(udp)) {
        int wsaErr = WSAGetLastError();
        closesocket(udp);
        tailwg_zeroize(&rawCfg, sizeof(rawCfg));
        if (err) *err = "Could not bind WireGuard UDP port " + std::to_string(cfg.listenPort);
        log::error("wg", "bind UDP port " + std::to_string(cfg.listenPort) + " failed: wsa=" + std::to_string(wsaErr));
        return false;
    }
    int alen = sizeof(bindAddr);
    getsockname(udp, reinterpret_cast<sockaddr*>(&bindAddr), &alen);
    const uint16_t actualPort = ntohs(bindAddr.sin_port);
    impl->udpSock = udp;

    impl->wakeSock = createLoopbackUdpSocket(impl->wakePort);
    if (impl->wakeSock == INVALID_SOCKET) {
        tailwg_zeroize(&rawCfg, sizeof(rawCfg));
        if (err) *err = "Could not create WireGuard wake socket";
        log::error("wg", "createLoopbackUdpSocket(wake) failed");
        return false;
    }

    tailwg_engine_callbacks_t engCbs{};
    engCbs.user_data = impl.get();
    engCbs.on_send_udp = &Impl::onEngineSendUdp;
    engCbs.on_recv_ip = &Impl::onEngineRecvIp;
    impl->engine = tailwg_engine_create(&rawCfg, &engCbs);
    tailwg_zeroize(&rawCfg, sizeof(rawCfg));
    if (!impl->engine) {
        if (err) *err = "Failed to initialize WireGuard engine";
        log::error("wg", "tailwg_engine_create failed");
        return false;
    }

    tailwg_net_callbacks_t netCbs{};
    netCbs.user_data = impl.get();
    netCbs.on_send_ip = &Impl::onNetSendIp;
    netCbs.on_udp_recv = &Impl::onNetUdpRecv;
    netCbs.on_tcp_accept = &Impl::onNetTcpAccept;
    netCbs.on_tcp_event = &Impl::onNetTcpEvent;
    impl->net = tailwg_net_create(impl->localIpBe, cfg.mtu, &netCbs);
    if (!impl->net) {
        if (err) *err = "Failed to initialize WireGuard userspace TCP/IP stack";
        log::error("wg", "tailwg_net_create failed");
        return false;
    }
    if (opts.localHttpTargetPort > 0) {
        tailwg_net_tcp_listen(impl->net, cfg.httpPort);
    }

    {
        std::lock_guard wlock(impl->workerMu);
        impl->worker = std::thread([impl] { impl->run(); });
    }
    {
        std::lock_guard lock(implMu_);
        impl_ = impl;
        boundUdpPort_.store(actualPort, std::memory_order_release);
        running_.store(true, std::memory_order_release);
    }
    log::info("wg", "started: localIp=" + cfg.localIp() +
                        " udpPort=" + std::to_string(actualPort) +
                        " httpPort=" + std::to_string(cfg.httpPort) +
                        " localHttpTarget=" + std::to_string(opts.localHttpTargetPort) +
                        " mtu=" + std::to_string(cfg.mtu) +
                        " peers=" + std::to_string(cfg.peers.size()) +
                        " loopbackOnly=" + (opts.loopbackOnly ? "1" : "0"));
    return true;
}

void Runtime::stop() {
    std::shared_ptr<Impl> impl;
    {
        std::lock_guard lock(implMu_);
        impl = std::move(impl_);
        running_.store(false, std::memory_order_release);
        boundUdpPort_.store(0, std::memory_order_release);
    }
    if (!impl) return;
    const uint64_t t0 = nowMs();
    impl->shutdown();
    log::info("wg", "stopped in " + std::to_string(nowMs() - t0) + "ms");
}

std::optional<WgInboundPeer> Runtime::lookupInboundPeer(int clientLoopbackPort) const {
    auto impl = acquireImpl();
    if (!impl) return std::nullopt;
    std::lock_guard lock(impl->registryMu);
    auto it = impl->inboundRegistry.find(clientLoopbackPort);
    if (it == impl->inboundRegistry.end()) return std::nullopt;
    return it->second;
}

void Runtime::registerSessionUdpPort(uint16_t rtcLocalPort) {
    auto impl = acquireImpl();
    if (!impl || rtcLocalPort == 0) return;
    std::lock_guard lock(impl->udpPortsMu);
    if (std::find(impl->registeredUdpPorts.begin(), impl->registeredUdpPorts.end(), rtcLocalPort) ==
        impl->registeredUdpPorts.end()) {
        impl->registeredUdpPorts.push_back(rtcLocalPort);
    }
}

void Runtime::unregisterSessionUdpPort(uint16_t rtcLocalPort) {
    auto impl = acquireImpl();
    if (!impl || rtcLocalPort == 0) return;
    std::lock_guard lock(impl->udpPortsMu);
    std::erase(impl->registeredUdpPorts, rtcLocalPort);
}

uint16_t Runtime::ensureGatewayPort(const std::string& peerIp) {
    auto impl = acquireImpl();
    if (!impl || impl->stopping.load(std::memory_order_acquire)) return 0;
    {
        std::lock_guard lock(impl->gwMapMu);
        if (auto it = impl->gwPortMap.find(peerIp); it != impl->gwPortMap.end()) {
            return it->second;
        }
    }
    uint16_t result = 0;
    bool done = false;
    std::mutex mu;
    std::condition_variable cv;
    {
        std::lock_guard lock(impl->cmdMu);
        if (impl->stopping.load(std::memory_order_acquire)) return 0;
        PendingCmd cmd{};
        cmd.type = PendingCmd::Type::EnsureGateway;
        cmd.peerIp = peerIp;
        cmd.portResult = &result;
        cmd.doneFlag = &done;
        cmd.doneMu = &mu;
        cmd.doneCv = &cv;
        impl->cmds.push_back(std::move(cmd));
    }
    impl->wake();
    std::unique_lock lk(mu);
    cv.wait_for(lk, std::chrono::seconds(2), [&] { return done; });
    return result;
}

bool Runtime::httpGet(const std::string& peerIp,
                      uint16_t port,
                      const std::string& path,
                      int timeoutMs,
                      int& statusOut,
                      std::string& bodyOut) {
    statusOut = 0;
    bodyOut.clear();
    auto impl = acquireImpl();
    if (!impl || impl->stopping.load(std::memory_order_acquire)) return false;
    uint32_t ipBe = strToIp(peerIp);
    if (ipBe == 0 || port == 0) return false;

    auto req = std::make_shared<SyncHttpReq>();
    req->peerIpBe = ipBe;
    req->port = port;
    req->reqText = "GET " + path + " HTTP/1.1\r\nHost: " + peerIp + ":" + std::to_string(port) +
                   "\r\nConnection: close\r\n\r\n";
    req->deadlineMs = nowMs() + static_cast<uint64_t>(std::max(100, timeoutMs));

    {
        std::lock_guard lock(impl->cmdMu);
        if (impl->stopping.load(std::memory_order_acquire)) return false;
        PendingCmd cmd{};
        cmd.type = PendingCmd::Type::SyncHttp;
        cmd.http = req;
        impl->cmds.push_back(std::move(cmd));
    }
    impl->wake();
    std::unique_lock lk(req->mu);
    req->cv.wait_for(lk, std::chrono::milliseconds(std::max(150, timeoutMs + 200)), [&] { return req->done; });
    if (!req->ok) {
        const uint64_t now = nowMs();
        if (impl->lastHttpFailLogMs == 0 || (now - impl->lastHttpFailLogMs) >= 10000ULL) {
            impl->lastHttpFailLogMs = now;
            log::warn("wg", "httpGet failed: " + peerIp + ":" + std::to_string(port) + path +
                                (req->done ? " (closed/timeout)" : " (cv wait timeout)"));
        }
        return false;
    }
    statusOut = req->status;
    bodyOut = std::move(req->body);
    return true;
}

std::vector<TailnetPeer> Runtime::discoverPeers(bool forceRefresh) {
    auto impl = acquireImpl();
    if (!impl || impl->stopping.load(std::memory_order_acquire)) return {};
    {
        std::lock_guard lock(impl->discoverMu);
        auto age = std::chrono::steady_clock::now() - impl->lastDiscover;
        if (!forceRefresh && impl->lastDiscover != std::chrono::steady_clock::time_point{} &&
            age < std::chrono::seconds(5)) {
            return impl->cachedPeers;
        }
    }

    const uint64_t t0 = nowMs();
    const std::string selfIp = impl->cfg.localIp();
    std::vector<std::string> candidateIps;
    std::vector<std::string> hubIps;
    auto pushUnique = [](std::vector<std::string>& v, const std::string& ip) {
        if (!ip.empty() && std::find(v.begin(), v.end(), ip) == v.end()) v.push_back(ip);
    };

    for (const auto& p : impl->cfg.peers) {
        auto targets = extractPeerTargetIps(p);
        for (const auto& ip : targets) {
            if (ip != selfIp) pushUnique(candidateIps, ip);
        }
        if (peerIsHubCandidate(p)) {
            bool addedHub = false;
            for (const auto& ip : targets) {
                if (ip != selfIp) {
                    pushUnique(hubIps, ip);
                    addedHub = true;
                }
            }
            if (!addedHub) {
                for (const auto& entry : p.allowedIps) {
                    tailwg_cidr_t cidr{};
                    if (tailwg_parse_cidr(entry.c_str(), &cidr) == 0 &&
                        cidr.prefix_len >= 16 && cidr.prefix_len <= 30) {
                        uint32_t mask = 0xFFFFFFFFu << (32u - cidr.prefix_len);
                        uint32_t gwIpBe = htonl((ntohl(cidr.ip_be) & mask) | 1u);
                        std::string gwIp = ipToStr(gwIpBe);
                        if (gwIp != selfIp) {
                            pushUnique(hubIps, gwIp);
                            pushUnique(candidateIps, gwIp);
                        }
                    }
                }
            }
        }
    }

    // Query hub peers for mesh-peers list (for hub-and-spoke auto-discovery)
    for (const auto& hubIp : hubIps) {
        if (impl->stopping.load(std::memory_order_acquire)) return {};
        int status = 0;
        std::string body;
        if (httpGet(hubIp, impl->cfg.httpPort, "/api/wg/mesh-peers", 1500, status, body) && status == 200) {
            auto doc = JsonDoc::parse(body);
            doc["peers"].forEachArray([&](JsonVal item) {
                std::string ip = item.isString() ? item.str() : item.str("ip");
                if (!ip.empty() && ip != selfIp && strToIp(ip) != 0) {
                    pushUnique(candidateIps, ip);
                }
            });
        }
    }

    std::vector<TailnetPeer> found;
    for (const auto& ip : candidateIps) {
        if (impl->stopping.load(std::memory_order_acquire)) return {};
        auto started = std::chrono::steady_clock::now();
        int status = 0;
        std::string body;
        if (!httpGet(ip, impl->cfg.httpPort, "/api/device", 1800, status, body) || status != 200) {
            continue;
        }
        auto doc = JsonDoc::parse(body);
        if (!doc.isObject() || doc.root().str("service") != "tailremote") continue;
        double elapsedMs = std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - started).count();
        uint16_t gwPort = ensureGatewayPort(ip);
        if (gwPort == 0) continue;

        TailnetPeer peer;
        peer.id = "wg:" + ip;
        peer.deviceId = doc.root().str("deviceId");
        peer.name = doc.root().str("name");
        if (peer.name.empty()) peer.name = ip;
        peer.dns = ip;
        peer.os = "windows";
        peer.url = "http://127.0.0.1:" + std::to_string(gwPort);
        peer.deviceType = doc.root().str("deviceType", "laptop") == "desktop" ? "desktop" : "laptop";
        peer.online = true;
        peer.available = true;
        peer.viewing = doc.root().boolean("viewing", false);
        peer.latencyMs = std::max(1, static_cast<int>(std::lround(elapsedMs)));
        peer.networkPath = "wireguard";
        peer.ips = {ip};
        found.push_back(std::move(peer));
    }

    const uint64_t elapsed = nowMs() - t0;
    const int foundCount = static_cast<int>(found.size());
    bool logDiscovery = (elapsed >= 1000ULL);
    {
        std::lock_guard lock(impl->discoverMu);
        if (impl->lastDiscoveredCount != foundCount) {
            impl->lastDiscoveredCount = foundCount;
            logDiscovery = true;
        }
        impl->cachedPeers = found;
        impl->lastDiscover = std::chrono::steady_clock::now();
    }
    if (logDiscovery) {
        log::info("wg", "discoverPeers: found=" + std::to_string(foundCount) +
                            "/" + std::to_string(candidateIps.size()) +
                            " elapsed=" + std::to_string(elapsed) + "ms");
    }
    return found;
}

WgStatusSnapshot Runtime::statusSnapshot() const {
    auto impl = acquireImpl();
    if (!impl) return {};
    std::lock_guard lock(impl->statusMu);
    return impl->statusCache;
}

} // namespace tv::wg
