#include <winsock2.h>
#include <ws2tcpip.h>
#include "HostInternal.h"
#include "TailHTTP.h"
#include "wireguard/WgConfig.h"
#include "wireguard/WgRuntime.h"
#include "wireguard/WgSdpRewrite.h"
#include "Log.h"
#include "WinFs.h"
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <thread>

using namespace tv;

#define CHECK(cond, msg) do { if (!(cond)) { std::fprintf(stderr, "FAIL: %s\n", msg); return 1; } } while (0)

namespace {

bool rawHttpRequest(uint16_t port,
                    const std::string& method,
                    const std::string& path,
                    const std::string& extraHeaders,
                    const std::string& body,
                    int& statusOut,
                    std::string& respBodyOut) {
    statusOut = 0;
    respBodyOut.clear();
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return false;
    DWORD timeout = 4000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char*>(&timeout), sizeof(timeout));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<char*>(&timeout), sizeof(timeout));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        closesocket(s);
        return false;
    }
    std::string req = method + " " + path + " HTTP/1.1\r\nHost: 127.0.0.1:" + std::to_string(port) + "\r\n";
    req += extraHeaders;
    if (!body.empty()) {
        req += "Content-Type: application/json\r\nContent-Length: " + std::to_string(body.size()) + "\r\n";
    }
    req += "Connection: close\r\n\r\n" + body;
    send(s, req.data(), static_cast<int>(req.size()), 0);

    std::string raw;
    char buf[4096];
    for (;;) {
        int n = recv(s, buf, sizeof(buf), 0);
        if (n <= 0) break;
        raw.append(buf, static_cast<size_t>(n));
    }
    closesocket(s);

    size_t hdrEnd = raw.find("\r\n\r\n");
    if (hdrEnd == std::string::npos) return false;
    size_t sp1 = raw.find(' ');
    if (sp1 == std::string::npos || sp1 > hdrEnd) return false;
    statusOut = std::atoi(raw.c_str() + sp1 + 1);
    respBodyOut = raw.substr(hdrEnd + 4);
    return true;
}

std::string makeMockAnswerSdp(const std::string& ip, uint16_t port) {
    return "v=0\r\n"
           "o=- 42 2 IN IP4 127.0.0.1\r\n"
           "s=-\r\n"
           "t=0 0\r\n"
           "m=video " + std::to_string(port) + " UDP/TLS/RTP/SAVPF 96\r\n"
           "c=IN IP4 " + ip + "\r\n"
           "a=candidate:1 1 udp 2122260223 " + ip + " " + std::to_string(port) + " typ host generation 0\r\n"
           "a=end-of-candidates\r\n";
}

struct UdpEchoServer {
    SOCKET sock = INVALID_SOCKET;
    uint16_t port = 0;
    std::atomic_bool stop{false};
    std::atomic<int> received{0};
    std::thread th;

    bool start() {
        sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (sock == INVALID_SOCKET) return false;
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (bind(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) return false;
        int len = sizeof(addr);
        getsockname(sock, reinterpret_cast<sockaddr*>(&addr), &len);
        port = ntohs(addr.sin_port);
        DWORD to = 100;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char*>(&to), sizeof(to));
        th = std::thread([this] {
            char buf[2048];
            while (!stop.load()) {
                sockaddr_in from{};
                int flen = sizeof(from);
                int n = recvfrom(sock, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&from), &flen);
                if (n > 0) {
                    received.fetch_add(1);
                    sendto(sock, buf, n, 0, reinterpret_cast<sockaddr*>(&from), flen);
                }
            }
        });
        return true;
    }

    ~UdpEchoServer() {
        stop.store(true);
        if (th.joinable()) th.join();
        if (sock != INVALID_SOCKET) closesocket(sock);
    }
};

uint16_t pickFreeUdpPort() {
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    int len = sizeof(addr);
    getsockname(s, reinterpret_cast<sockaddr*>(&addr), &len);
    uint16_t port = ntohs(addr.sin_port);
    closesocket(s);
    return port;
}

bool sendUdpAndExpectEcho(uint16_t targetPort, const std::string& payload) {
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return false;
    DWORD to = 2500;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char*>(&to), sizeof(to));
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons(targetPort);
    sendto(s, payload.data(), static_cast<int>(payload.size()), 0,
           reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
    char buf[2048];
    sockaddr_in from{};
    int flen = sizeof(from);
    int n = recvfrom(s, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&from), &flen);
    closesocket(s);
    return n == static_cast<int>(payload.size()) && std::memcmp(buf, payload.data(), payload.size()) == 0;
}

int testConfigAndSdp() {
    wg::WgConfig cfg;
    cfg.enabled = true;
    cfg.address = "10.77.0.5/24";
    cfg.listenPort = 51822;
    std::string err;
    CHECK(wg::ensureWgKeys(cfg, &err), err.c_str());
    CHECK(!cfg.privateKey.empty() && !cfg.publicKey.empty(), "keys generated");

    wg::WgPeerConfig p;
    p.name = "PeerB";
    wg::WgConfig other;
    CHECK(wg::ensureWgKeys(other, &err), err.c_str());
    p.publicKey = other.publicKey;
    p.endpoint = "127.0.0.1:51823";
    p.allowedIps = {"10.77.0.6/32"};
    cfg.peers.push_back(p);

    std::string conf = wg::exportWgConfText(cfg, true);
    CHECK(!conf.empty(), "export conf non-empty");
    wg::WgConfig parsed;
    CHECK(wg::importWgConfText(conf, parsed, &err), err.c_str());
    CHECK(parsed.publicKey == cfg.publicKey && parsed.peers.size() == 1, "conf round-trip");

    auto doc = MutJsonDoc::object();
    wg::writeWgConfigJson(doc.root().addObj("wireguard"), cfg, true);
    auto jdoc = JsonDoc::parse(doc.dump());
    auto fromJson = wg::parseWgConfig(jdoc.root());
    CHECK(fromJson.enabled && fromJson.publicKey == cfg.publicKey && fromJson.listenPort == 51822, "JSON round-trip");

    std::string sdp = makeMockAnswerSdp("10.77.0.2", 45678);
    std::string remoteIp, rewritten;
    uint16_t remotePort = 0;
    CHECK(wg::rewriteAnswerSdpForGateway(sdp, remoteIp, remotePort, "127.0.0.1", 55555, rewritten), "SDP rewrite ok");
    CHECK(remoteIp == "10.77.0.2" && remotePort == 45678, "extracted remote candidate");
    CHECK(rewritten.find("127.0.0.1 55555 typ host") != std::string::npos, "candidate rewritten");
    CHECK(rewritten.find("c=IN IP4 127.0.0.1") != std::string::npos, "c= line rewritten");
    CHECK(rewritten.find("m=video 55555 ") != std::string::npos, "m= port rewritten");
    return 0;
}

int testTwoNodeE2E() {
    uint16_t portA = pickFreeUdpPort();
    uint16_t portB = pickFreeUdpPort();
    uint16_t httpPort = 17944;

    wg::WgConfig cfgA, cfgB;
    cfgA.enabled = true; cfgA.address = "10.77.0.1/24"; cfgA.listenPort = portA; cfgA.httpPort = httpPort;
    cfgB.enabled = true; cfgB.address = "10.77.0.2/24"; cfgB.listenPort = portB; cfgB.httpPort = httpPort;
    CHECK(wg::ensureWgKeys(cfgA) && wg::ensureWgKeys(cfgB), "keygen A/B");

    cfgA.peers.push_back({"NodeB", cfgB.publicKey, "", "127.0.0.1:" + std::to_string(portB), {"10.77.0.2/32"}, 25});
    cfgB.peers.push_back({"NodeA", cfgA.publicKey, "", "127.0.0.1:" + std::to_string(portA), {"10.77.0.1/32"}, 25});

    UdpEchoServer mockRtc, unregRtc;
    CHECK(mockRtc.start() && unregRtc.start(), "mock RTC UDP servers started");

    // Node B internal HTTP server secured by registerWireGuardAuth
    host_detail::HostState stateB;
    stateB.wgCfg = cfgB;
    stateB.sessions.emplace(
        "00000000-0000-0000-0000-000000000001",
        host_detail::Active{"other-owner", "", {}, false, nullptr, "", host_detail::TransportMode::WireGuard, 0});
    http::Server srvB;
    CHECK(srvB.wsaOk(), "srvB wsaOk");
    host_detail::registerWireGuardAuth(srvB, stateB);
    srvB.Get("/api/device", [](const http::Request&, http::Response& res) {
        auto d = MutJsonDoc::object();
        d.root().set("service", "tailremote").set("deviceId", "dev-node-b").set("name", "Node B").set("deviceType", "desktop").set("viewing", false);
        host_detail::reply(res, d);
    });
    srvB.Post("/api/offer", [&mockRtc](const http::Request&, http::Response& res) {
        auto d = MutJsonDoc::object();
        d.root().set("sessionID", "sess-1").set("sdp", makeMockAnswerSdp("10.77.0.2", mockRtc.port));
        host_detail::reply(res, d);
    });
    host_detail::registerSessionRoutes(srvB, false, stateB, host_detail::TransportMode::WireGuard);
    int localHttpB = srvB.bind_to_any_port("127.0.0.1");
    CHECK(localHttpB > 0, "srvB bound");
    std::thread thB([&srvB] { srvB.listen_after_bind(); });
    struct ServerGuard {
        http::Server& s;
        std::thread& t;
        ~ServerGuard() { s.stop(); if (t.joinable()) t.join(); }
    } srvGuardB{srvB, thB};

    auto rtB = std::make_shared<wg::Runtime>();
    stateB.wgRuntime = rtB;
    struct RtGuard {
        std::shared_ptr<wg::Runtime> rt;
        host_detail::HostState* st = nullptr;
        ~RtGuard() { if (rt) rt->stop(); if (st) st->wgRuntime.reset(); }
    } rtGuardB{rtB, &stateB};
    CHECK(rtB->start(cfgB, {static_cast<uint16_t>(localHttpB), true}), "rtB start");
    rtB->registerSessionUdpPort(mockRtc.port);

    wg::Runtime rtA;
    CHECK(rtA.start(cfgA, {0, true}), "rtA start");

    // 1. Unauthorized direct local access to Node B internal wgHttpServer must return 403
    int stUnauth = 0;
    std::string bodyUnauth;
    CHECK(rawHttpRequest(static_cast<uint16_t>(localHttpB), "GET", "/api/device", "", "", stUnauth, bodyUnauth), "unauth req sent");
    CHECK(stUnauth == 403, "unauthorized direct hit to wgHttpServer must be 403");

    // 2. Peer discovery over userspace WireGuard TCP
    auto peers = rtA.discoverPeers(true);
    CHECK(peers.size() == 1, "Node A discovers Node B");
    CHECK(peers[0].name == "Node B" && peers[0].networkPath == "wireguard", "discovered peer metadata");

    // 2b. Regression: sessionRoute over WireGuard must not recursively lock state.mutex in ownerOf().
    int sessStatus = 0;
    std::string sessBody;
    CHECK(rtA.httpGet("10.77.0.2", httpPort, "/api/sessions/00000000-0000-0000-0000-000000000001/stats", 3000,
                      sessStatus, sessBody) && sessStatus == 404,
          "WG sessionRoute returned 404 without recursive mutex lock crash");
    uint16_t gwPort = rtA.ensureGatewayPort("10.77.0.2");
    CHECK(gwPort > 0, "gateway port allocated");

    // 3. Gateway GET /api/device
    int st = 0;
    std::string body;
    CHECK(rawHttpRequest(gwPort, "GET", "/api/device", "", "", st, body) && st == 200, "gateway GET /api/device");
    CHECK(body.find("dev-node-b") != std::string::npos, "deviceId returned through WG");

    // 4. CSRF Origin check on Node A gateway
    int stCsrf = 0;
    std::string bodyCsrf;
    CHECK(rawHttpRequest(gwPort, "POST", "/api/offer", "Origin: https://evil.example\r\n", "{}", stCsrf, bodyCsrf), "csrf req sent");
    CHECK(stCsrf == 403, "cross-origin POST to gateway must be 403");

    // 5. Gateway POST /api/offer -> SDP rewrite -> real encrypted UDP echo through WG!
    std::string okOrigin = "Origin: http://127.0.0.1:" + std::to_string(gwPort) + "\r\n";
    CHECK(rawHttpRequest(gwPort, "POST", "/api/offer", okOrigin, R"({"sdp":"v=0"})", st, body) && st == 200,
          "gateway POST /api/offer");
    auto offerDoc = JsonDoc::parse(body);
    std::string sdpOut = offerDoc.root().str("sdp");
    std::string gwIp;
    uint16_t gwUdpPort = 0;
    CHECK(wg::extractRemoteCandidate(sdpOut, gwIp, gwUdpPort), "rewritten SDP has candidate");
    CHECK(gwIp == "127.0.0.1" && gwUdpPort != mockRtc.port, "candidate rewritten to local loopback relay");
    CHECK(sendUdpAndExpectEcho(gwUdpPort, "hello-webrtc-over-wg"), "encrypted UDP echo through WG succeeded");
    CHECK(mockRtc.received.load() >= 1, "mock RTC received packet");

    // 6. Unregistered UDP port on Node B must never receive packets
    rtB->unregisterSessionUdpPort(mockRtc.port);
    CHECK(!sendUdpAndExpectEcho(gwUdpPort, "blocked-after-unregister"), "unregistered UDP port must be dropped");
    CHECK(unregRtc.received.load() == 0, "unregRtc received zero packets");

    rtA.stop();
    rtB->stop();
    stateB.wgRuntime.reset();
    srvB.stop();
    if (thB.joinable()) thB.join();
    std::printf("test_wireguard_host: 2-node E2E PASSED\n");
    return 0;
}

int testThreeNodeHubE2E() {
    uint16_t portH = pickFreeUdpPort();
    uint16_t portA = pickFreeUdpPort();
    uint16_t portB = pickFreeUdpPort();
    uint16_t httpPort = 17945;

    wg::WgConfig cfgH, cfgA, cfgB;
    cfgH.enabled = true; cfgH.address = "10.77.0.1/24"; cfgH.listenPort = portH; cfgH.httpPort = httpPort; cfgH.enableRelayForwarding = true;
    cfgA.enabled = true; cfgA.address = "10.77.0.2/24"; cfgA.listenPort = portA; cfgA.httpPort = httpPort;
    cfgB.enabled = true; cfgB.address = "10.77.0.3/24"; cfgB.listenPort = portB; cfgB.httpPort = httpPort;
    CHECK(wg::ensureWgKeys(cfgH) && wg::ensureWgKeys(cfgA) && wg::ensureWgKeys(cfgB), "keygen H/A/B");

    cfgH.peers.push_back({"NodeA", cfgA.publicKey, "", "", {"10.77.0.2/32"}, 0});
    cfgH.peers.push_back({"NodeB", cfgB.publicKey, "", "", {"10.77.0.3/32"}, 0});
    cfgA.peers.push_back({"Hub", cfgH.publicKey, "", "127.0.0.1:" + std::to_string(portH), {"10.77.0.0/24"}, 25});
    cfgB.peers.push_back({"Hub", cfgH.publicKey, "", "127.0.0.1:" + std::to_string(portH), {"10.77.0.0/24"}, 25});

    // Hub HTTP server exposing /api/wg/mesh-peers
    host_detail::HostState stateH;
    stateH.wgCfg = cfgH;
    http::Server srvH;
    host_detail::registerWireGuardAuth(srvH, stateH);
    srvH.Get("/api/wg/mesh-peers", [&cfgH](const http::Request&, http::Response& res) {
        auto d = MutJsonDoc::object();
        auto arr = d.root().addArr("peers");
        for (const auto& p : cfgH.peers) {
            for (const auto& ip : wg::extractPeerTargetIps(p)) arr.push(ip);
        }
        host_detail::reply(res, d);
    });
    srvH.Get("/api/device", [](const http::Request&, http::Response& res) {
        auto d = MutJsonDoc::object();
        d.root().set("service", "tailremote").set("deviceId", "dev-hub").set("name", "Hub");
        host_detail::reply(res, d);
    });
    int localHttpH = srvH.bind_to_any_port("127.0.0.1");
    std::thread thH([&srvH] { srvH.listen_after_bind(); });
    struct ServerGuard {
        http::Server& s;
        std::thread& t;
        ~ServerGuard() { s.stop(); if (t.joinable()) t.join(); }
    } guardH{srvH, thH};

    // Node B HTTP server
    host_detail::HostState stateB;
    stateB.wgCfg = cfgB;
    http::Server srvB;
    host_detail::registerWireGuardAuth(srvB, stateB);
    srvB.Get("/api/device", [](const http::Request&, http::Response& res) {
        auto d = MutJsonDoc::object();
        d.root().set("service", "tailremote").set("deviceId", "dev-spoke-b").set("name", "Spoke B");
        host_detail::reply(res, d);
    });
    int localHttpB = srvB.bind_to_any_port("127.0.0.1");
    std::thread thB([&srvB] { srvB.listen_after_bind(); });
    ServerGuard guardB{srvB, thB};

    auto rtH = std::make_shared<wg::Runtime>();
    stateH.wgRuntime = rtH;
    auto rtB = std::make_shared<wg::Runtime>();
    stateB.wgRuntime = rtB;
    wg::Runtime rtA;
    struct RtGuard {
        std::shared_ptr<wg::Runtime> rt;
        host_detail::HostState* st = nullptr;
        ~RtGuard() { if (rt) rt->stop(); if (st) st->wgRuntime.reset(); }
    } rtGuardH{rtH, &stateH}, rtGuardB{rtB, &stateB};
    CHECK(rtH->start(cfgH, {static_cast<uint16_t>(localHttpH), true}), "rtH start");
    CHECK(rtB->start(cfgB, {static_cast<uint16_t>(localHttpB), true}), "rtB start");
    CHECK(rtA.start(cfgA, {0, true}), "rtA start");

    // Node B pings Hub first so Hub learns B's roaming UDP endpoint
    int st = 0;
    std::string body;
    CHECK(rtB->httpGet("10.77.0.1", httpPort, "/api/device", 3000, st, body) && st == 200, "B reached Hub");

    // Node A auto-discovers Hub (.1) AND Spoke B (.3) through /api/wg/mesh-peers + Hub relay!
    auto peers = rtA.discoverPeers(true);
    bool foundSpokeB = false;
    for (const auto& p : peers) {
        if (p.dns == "10.77.0.3" && p.name == "Spoke B") foundSpokeB = true;
    }
    CHECK(foundSpokeB, "Node A auto-discovered Spoke B via Hub mesh-peers");

    int stRelay = 0;
    std::string bodyRelay;
    CHECK(rtA.httpGet("10.77.0.3", httpPort, "/api/device", 3000, stRelay, bodyRelay) && stRelay == 200,
          "Node A reached Spoke B /api/device through Hub relay");
    CHECK(bodyRelay.find("dev-spoke-b") != std::string::npos, "relayed response payload ok");

    rtA.stop();
    rtB->stop();
    rtH->stop();
    stateB.wgRuntime.reset();
    stateH.wgRuntime.reset();
    srvB.stop();
    srvH.stop();
    if (thB.joinable()) thB.join();
    if (thH.joinable()) thH.join();
    std::printf("test_wireguard_host: 3-node Hub-and-Spoke E2E PASSED\n");
    return 0;
}

int testConcurrentStopStress() {
    auto cfg = wg::WgConfig{};
    wg::ensureWgKeys(cfg);
    cfg.enabled = true;
    cfg.address = "10.77.0.10/24";
    cfg.listenPort = 0;
    wg::WgPeerConfig peer;
    wg::WgConfig peerCfg;
    wg::ensureWgKeys(peerCfg);
    peer.name = "Peer";
    peer.publicKey = peerCfg.publicKey;
    peer.endpoint = "127.0.0.1:59999";
    peer.allowedIps = {"10.77.0.11/32"};
    cfg.peers.push_back(peer);

    auto rt = std::make_shared<wg::Runtime>();
    std::atomic_bool done{false};
    std::vector<std::thread> readers;
    readers.emplace_back([&] {
        while (!done.load(std::memory_order_relaxed)) {
            (void)rt->statusSnapshot();
            (void)rt->lookupInboundPeer(12345);
            rt->registerSessionUdpPort(45000);
            rt->unregisterSessionUdpPort(45000);
        }
    });
    readers.emplace_back([&] {
        while (!done.load(std::memory_order_relaxed)) {
            (void)rt->ensureGatewayPort("10.77.0.11");
            int st = 0;
            std::string body;
            (void)rt->httpGet("10.77.0.11", 7444, "/api/device", 150, st, body);
        }
    });
    readers.emplace_back([&] {
        while (!done.load(std::memory_order_relaxed)) {
            (void)rt->discoverPeers(true);
        }
    });

    for (int i = 0; i < 6; ++i) {
        CHECK(rt->start(cfg, {0, true}), "stress start");
        Sleep(25);
        rt->stop();
    }
    done.store(true, std::memory_order_relaxed);
    for (auto& t : readers) t.join();
    std::printf("test_wireguard_host: concurrent start/stop stress PASSED\n");
    return 0;
}

int testRuntimeLogAndRotation() {
    std::wstring dir = fs::join(fs::tempDirectory(), L"tr-log-test-" + std::to_wstring(GetCurrentProcessId()));
    fs::removeAll(dir);
    std::wstring logFile = fs::join(dir, L"tailremote.log");
    log::init("test", logFile);
    CHECK(log::isInitialized(), "log initialized");
    CHECK(log::path() == logFile, "log path matches override");
    log::info("wg", "hello\r\nworld");

    std::string chunk(1024, 'x');
    for (int i = 0; i < 4200; ++i) {
        log::info("rot", chunk);
    }
    log::shutdown();
    uint64_t activeSz = 0, backupSz = 0;
    CHECK(fs::fileSize(logFile, activeSz) && activeSz > 0, "active log exists");
    CHECK(fs::fileSize(logFile + L".1", backupSz) && backupSz >= 4ull * 1024ull * 1024ull, "backup log rotated");
    fs::removeAll(dir);
    std::printf("test_wireguard_host: runtime log & rotation PASSED\n");
    return 0;
}

} // namespace

int main() {
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);
    int rc = 0;
    if (testConfigAndSdp() != 0) rc = 1;
    else if (testTwoNodeE2E() != 0) rc = 1;
    else if (testThreeNodeHubE2E() != 0) rc = 1;
    else if (testConcurrentStopStress() != 0) rc = 1;
    else if (testRuntimeLogAndRotation() != 0) rc = 1;
    WSACleanup();
    if (rc == 0) std::printf("test_wireguard_host: ALL PASSED\n");
    return rc;
}
