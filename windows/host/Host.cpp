#include <winsock2.h>
#include "Host.h"
#include "HostInternal.h"
#include "Log.h"
#include "mdns/DirectMdns.h"
#include "DisplayModes.h"
#include "Firewall.h"
#include "Service.h"
#include "SettingsStore.h"
#include "VirtualDisplay.h"
#include "WinFs.h"
#include <algorithm>
#include <charconv>
#include <cmath>
#include <objbase.h>
#include <roapi.h>
#include <thread>
#include <vector>

namespace tv {
namespace host_detail {
void reply(Res& res, const MutJsonDoc& body, int status) {
    res.status = status;
    res.set_content(body.dump(), "application/json");
}
void replyError(Res& res, std::string_view msg, int status) {
    auto doc = MutJsonDoc::object();
    doc.root().set("error", msg);
    reply(res, doc, status);
}
JsonDoc parseBody(const std::string& text) {
    return JsonDoc::parse(text);
}
void registerPeersRoute(http::Server& server, HostState& state, std::function<void()> onLocalRequest) {
    server.Get("/api/peers", [&state, onLocalRequest = std::move(onLocalRequest)](const Req& r, Res& res) {
        const bool refresh = r.has_param("refresh") && r.get_param_value("refresh") == "1";
        if (refresh && onLocalRequest && state.local && state.local(r)) onLocalRequest();
        std::vector<TailnetPeer> peers;
        bool online = false;
        std::shared_ptr<wg::Runtime> wgRt;
        bool wgOn = false;
        std::shared_ptr<DirectMdnsBrowser> lanBrowser;
        std::string selfDeviceId;
        uint16_t selfDirectPort = 0;
        {
            std::lock_guard lock(state.mutex);
            online = !state.net.authority.empty();
            peers = state.net.peers;
            wgOn = state.wgCfg.enabled;
            wgRt = state.wgRuntime;
            lanBrowser = state.lanMdnsBrowser;
            selfDeviceId = state.selfDeviceId;
            selfDirectPort = state.boundDirectPort;
        }
        auto writePeers = [&](const std::vector<TailnetPeer>& list, bool complete) {
            auto outDoc = MutJsonDoc::array();
            for (const auto& p : list) {
                auto row = outDoc.root().pushObj();
                row.set("id", p.id);
                if (!p.deviceId.empty()) row.set("deviceId", p.deviceId);
                row.set("name", p.name)
                   .set("dns", p.dns)
                   .set("os", p.os)
                   .set("url", p.url.empty() ? (p.dns.empty() ? std::string() : ("https://" + p.dns + ":7443")) : p.url)
                   .set("deviceType", p.deviceType.empty() ? "laptop" : p.deviceType)
                   .set("available", p.available)
                   .set("canWake", !p.lan.empty())
                   .set("viewing", p.viewing);
                if (!p.lan.empty()) {
                    row.set("mac", p.lan.front().mac)
                       .set("broadcast", p.lan.front().broadcast)
                       .set("subnet", p.lan.front().subnet);
                }
                if (p.latencyMs) row.set("latencyMs", *p.latencyMs);
                if (!p.networkPath.empty()) row.set("networkPath", p.networkPath);
                if (!p.lastSeen.empty()) row.set("lastSeen", p.lastSeen);
            }
            res.set_header("X-Discovery-Complete", complete ? "1" : "0");
            reply(res, outDoc);
        };
        std::vector<TailnetPeer> merged;
        if (online) {
            merged = state.peerCache.get(peers, refresh);
        }
        if (wgOn && wgRt && wgRt->running()) {
            auto wgPeers = wgRt->discoverPeers(refresh);
            for (auto& wp : wgPeers) {
                bool dup = false;
                if (!wp.deviceId.empty()) {
                    for (const auto& existing : merged) {
                        if (!existing.deviceId.empty() && existing.deviceId == wp.deviceId) {
                            dup = true;
                            break;
                        }
                    }
                }
                if (!dup) merged.push_back(std::move(wp));
            }
        }
        if (lanBrowser) {
            std::vector<std::string> selfIPs;
            if (selfDirectPort > 0) {
                for (const auto& iface : listDirectInterfaces()) {
                    selfIPs.push_back(iface.address);
                }
            }
            auto lanPeers = lanBrowser->discoverPeers(refresh, selfDeviceId, selfIPs, selfDirectPort);
            for (auto& lp : lanPeers) {
                bool skipOnlineDup = false;
                size_t replaceIdx = merged.size();
                if (!lp.deviceId.empty()) {
                    for (size_t i = 0; i < merged.size(); ++i) {
                        if (!merged[i].deviceId.empty() &&
                            _stricmp(merged[i].deviceId.c_str(), lp.deviceId.c_str()) == 0) {
                            if (merged[i].available) {
                                skipOnlineDup = true;
                                break;
                            }
                            replaceIdx = i;
                        }
                    }
                }
                if (skipOnlineDup) continue;
                if (replaceIdx < merged.size()) {
                    merged[replaceIdx] = std::move(lp);
                } else {
                    merged.push_back(std::move(lp));
                }
            }
        }
        writePeers(merged, true);
    });
}
} // namespace host_detail
using namespace host_detail;

bool serve(bool test, std::atomic_bool& quitting, void* fixtureWindow, const char* testOutput,
           const HostTestOptions* options, std::string* errOut) {
    if (!test) options = nullptr;
    auto web = options && !options->webDirOverride.empty() ? options->webDirOverride : fs::join(executableDirectory(), L"Web");
    if (!fs::exists(fs::join(web, L"index.html"))) {
        if (errOut) *errOut = "Missing Web assets";
        return false;
    }
    HostState state(options ? options->transferDirectory : std::wstring{});
    state.test = test;
    state.physicalModes = !test || testOutput;
    state.port = options ? options->port : (test ? 17582 : 17581);
    state.localHost = "127.0.0.1:" + std::to_string(state.port);
    state.localKey = settings::generateLocalKey();
    if (state.localKey.empty()) {
        if (errOut) *errOut = "Could not generate local management key";
        return false;
    }
    const std::wstring localKeyOverride = options ? options->localKeyPath : std::wstring{};
    const bool persistLocalKey = !test || !localKeyOverride.empty();
    if (persistLocalKey && !settings::writeLocalKey(state.localKey, localKeyOverride, errOut)) {
        return false;
    }
    struct LocalKeyCleanup {
        bool active = false;
        std::string key;
        std::wstring pathOverride;
        ~LocalKeyCleanup() {
            if (active) settings::removeLocalKey(key, pathOverride);
        }
    } localKeyCleanup{persistLocalKey, state.localKey, localKeyOverride};
    state.web = std::move(web);
    state.directCfg = test ? DirectConfig{} : loadDirectConfig();
    if (!test && state.directCfg.enabled && state.directCfg.token.empty()) {
        state.directCfg.token = generateDirectToken();
        if (!state.directCfg.token.empty()) saveDirectConfig(state.directCfg);
    }
    if (!test || options) {
        auto dir = fs::parentPath(test ? localKeyOverride : settings::defaultLocalKeyPath());
        if (!dir.empty() && state.auth.load(dir)) {
            state.directCfg.hostKey = state.auth.tls.load(fs::join(dir, L"direct.key"));
        }
        state.directCfg.deviceId = settings::loadOrCreateDeviceId(test ? fs::join(dir, L"device.id") : std::wstring{});
    }
    state.wgCfg = test ? wg::WgConfig{} : wg::loadWgConfig();
    state.restorePending = state.physicalModes;
    if (!test && !options) {
        state.selfDeviceId = settings::loadOrCreateDeviceId();
        state.lanMdnsBrowser = std::make_shared<DirectMdnsBrowser>();
        state.lanMdnsBrowser->start();
    }

    http::Server server;
    if (!server.wsaOk()) {
        if (errOut) *errOut = "Winsock initialization failed";
        return false;
    }
    std::mutex directServerMutex;
    uint16_t boundDirectPort = 0;
    std::atomic_bool directBindPending{false};
    std::unique_ptr<http::Server> directServer;
    std::thread directThread;
    DirectMdnsAdvertiser directMdns;

    std::mutex wgServerMutex;
    std::unique_ptr<http::Server> wgHttpServer;
    std::thread wgHttpThread;

    auto& mutex = state.mutex;
    auto& net = state.net;
    auto& directCfg = state.directCfg;
    auto& directError = state.directError;
    auto& wgCfg = state.wgCfg;
    auto& wgError = state.wgError;
    auto& lastSessionError = state.lastSessionError;
    auto& lastSessionErrorAtMs = state.lastSessionErrorAtMs;
    auto& authFailures = state.authFailures;
    auto& rtc = state.rtc;
    auto& transfer = state.transfer;
    auto& updaterMgr = state.updaterMgr;
    auto& sessions = state.sessions;
    auto& restorePending = state.restorePending;
    auto& idleSince = state.idleSince;

    auto syncMdnsLocked = [&] {
        if (test || options || quitting) {
            directMdns.stop();
            return;
        }
        std::string authority;
        bool directOn = false;
        {
            std::lock_guard lock(mutex);
            authority = net.authority;
            directOn = directCfg.enabled;
        }
        const bool hasDirect = directOn && directServer && boundDirectPort > 0;
        std::string hostIP;
        if (hasDirect) {
            auto ifaces = listDirectInterfaces();
            if (!ifaces.empty()) hostIP = ifaces.front().address;
        }
        const auto& devId = directCfg.deviceId;
        if (!authority.empty() && hasDirect && !hostIP.empty()) {
            directMdns.start(deviceName(), hostIP, boundDirectPort, "http", "https://" + authority, devId, directCfg.hostKey);
            return;
        }
        if (!authority.empty()) {
            uint16_t servePort = 7443;
            if (auto colon = authority.rfind(':'); colon != std::string::npos) {
                unsigned long parsed = std::strtoul(authority.c_str() + colon + 1, nullptr, 10);
                if (parsed > 0 && parsed <= 65535) servePort = static_cast<uint16_t>(parsed);
            }
            directMdns.start(deviceName(), {}, servePort, {}, "https://" + authority, devId, directCfg.hostKey);
            return;
        }
        if (hasDirect) {
            directMdns.start(deviceName(), hostIP, boundDirectPort, "http", {}, devId, directCfg.hostKey);
            return;
        }
        directMdns.stop();
    };

    auto syncMdns = [&] {
        std::lock_guard dlock(directServerMutex);
        syncMdnsLocked();
    };

    auto refresh = [&] {
        bool wasConnected = false;
        {
            std::lock_guard lock(mutex);
            wasConnected = !net.authority.empty();
        }
        auto attempt = [&]() -> TailnetResult {
            TailnetResult r;
            if (test) {
                r.net.ip = "127.0.0.1";
                return r;
            }
            r = readTailnet();
            if (!r.ok()) return r;
            if (!configureServe(r.net, r.error, &r.errKind)) {
                if (r.errKind == TailnetErrKind::None) r.errKind = TailnetErrKind::Fatal;
            }
            return r;
        };
        TailnetResult res = attempt();
        if (!res.ok() && res.errKind == TailnetErrKind::Transient && wasConnected) {
            for (int i = 0; i < 10 && !quitting; ++i) Sleep(200);
            if (quitting) return;
            res = attempt();
        }
        Tailnet current = std::move(res.net);
        if (!res.ok()) {
            current.authority.clear();
            current.error = res.error;
        }
        std::string prevAuth, prevErr;
        {
            std::lock_guard lock(mutex);
            prevAuth = net.authority;
            prevErr = net.error;
            net = std::move(current);
        }
        if (!test && (prevAuth != net.authority || prevErr != net.error)) {
            log::info("tailnet", "state changed: authority=" +
                                     (net.authority.empty() ? std::string("(none)") : net.authority) +
                                     (net.error.empty() ? std::string() : (" error=" + net.error)));
        }
        syncMdns();
    };
    state.available = [test, fixtureWindow, testOutput, options] {
        if (options && !fixtureWindow && !testOutput) {
            Display d{};
            d.id = "fixture";
            d.bounds = {0, 0, 640, 480};
            return std::vector<Display>{d};
        }
        auto outputs = displays();
        if (test && testOutput)
            std::erase_if(outputs,[&](const auto& d){return d.primary || d.id!=testOutput;});
        if (test && fixtureWindow) {
            auto window = static_cast<HWND>(fixtureWindow);
            auto monitor = MonitorFromWindow(window,MONITOR_DEFAULTTONEAREST);
            std::erase_if(outputs,[&](auto& d) {
                HMONITOR m = d.monitor;
                if (!m && d.output) { DXGI_OUTPUT_DESC info{}; d.output->GetDesc(&info); m = info.Monitor; }
                return m != monitor;
            });
            if (!outputs.empty()) {
                auto& d=outputs.front();
                d.id="fixture"; d.primary=true; d.window=window;
                GetClientRect(window,&d.bounds);
            }
        }
        return outputs;
    };
    auto restoreModes = [&] {
        bool complete=true;
        for (auto& d : state.available()) if (!modes::restore(d)) complete=false;
        return complete;
    };
    using Clock = std::chrono::steady_clock;
    state.local = [&state](const Req& r){
        static std::atomic<uint64_t> lastRejectLogMs{0};
        const std::string host = r.get_header_value("Host");
        const char* reason = nullptr;
        if (host != state.localHost) reason = "host-mismatch";
        else if (r.has_header("X-Forwarded-For")) reason = "x-forwarded-for";
        else if (state.localKey.empty()) reason = "server-key-empty";
        else {
            const std::string provided = r.get_header_value(settings::kLocalKeyHeader);
            if (provided.empty()) reason = "header-missing";
            else if (!constantTimeEqual(provided, state.localKey)) reason = "key-mismatch";
        }
        if (!reason) return true;
        const uint64_t now = GetTickCount64();
        uint64_t prev = lastRejectLogMs.load(std::memory_order_relaxed);
        if (!state.test && (prev == 0 || (now - prev) >= 5000ULL)) {
            lastRejectLogMs.store(now, std::memory_order_relaxed);
            log::warn("auth", std::string("local check rejected: reason=") + reason +
                                  " path=" + r.path + " host=" + host + " expected=" + state.localHost);
        }
        return false;
    };
    registerTailnetAuth(server, state);
    registerApprovalRoutes(server, state);
    updaterMgr.setOnStateChanged([&](const updater::RemoteSnapshot& snap) {
        if (quitting) return;
        uint8_t stateCode = 0;
        switch (snap.phase) {
        case updater::RemotePhase::Idle:        stateCode = 0; break;
        case updater::RemotePhase::Available:   stateCode = 2; break;
        case updater::RemotePhase::Downloading: stateCode = 3; break;
        case updater::RemotePhase::Verifying:   stateCode = 4; break;
        case updater::RemotePhase::Installing:  stateCode = 5; break;
        case updater::RemotePhase::Error:       stateCode = 6; break;
        }
        uint8_t progressPct = 255u;
        if (std::isfinite(snap.progress)) {
            const double clamped = std::max(0.0, std::min(1.0, snap.progress));
            progressPct = static_cast<uint8_t>(std::lround(clamped * 100.0));
        }
        const std::string_view avail = (snap.phase != updater::RemotePhase::Idle) ? std::string_view(snap.available) : std::string_view{};
        const std::string_view err = (snap.phase == updater::RemotePhase::Error) ? std::string_view(snap.error) : std::string_view{};
        const std::string_view notes = (snap.phase != updater::RemotePhase::Idle) ? std::string_view(snap.notes) : std::string_view{};
        const uint16_t availLen = static_cast<uint16_t>(std::min<size_t>(avail.size(), 0xFFFFu));
        const uint16_t errLen = static_cast<uint16_t>(std::min<size_t>(err.size(), 0xFFFFu));
        const uint16_t notesLen = static_cast<uint16_t>(std::min<size_t>(notes.size(), 0xFFFFu));
        std::vector<uint8_t> frame;
        frame.reserve(9u + availLen + errLen + notesLen);
        frame.push_back(0x16u);
        frame.push_back(stateCode);
        frame.push_back(progressPct);
        frame.push_back(static_cast<uint8_t>(availLen & 0xFFu));
        frame.push_back(static_cast<uint8_t>((availLen >> 8) & 0xFFu));
        frame.insert(frame.end(), avail.data(), avail.data() + availLen);
        frame.push_back(static_cast<uint8_t>(errLen & 0xFFu));
        frame.push_back(static_cast<uint8_t>((errLen >> 8) & 0xFFu));
        frame.insert(frame.end(), err.data(), err.data() + errLen);
        frame.push_back(static_cast<uint8_t>(notesLen & 0xFFu));
        frame.push_back(static_cast<uint8_t>((notesLen >> 8) & 0xFFu));
        frame.insert(frame.end(), notes.data(), notes.data() + notesLen);
        std::vector<std::shared_ptr<Session>> targets;
        {
            std::lock_guard lock(mutex);
            targets.reserve(sessions.size());
            for (const auto& [k, active] : sessions) targets.push_back(active.session);
        }
        for (const auto& s : targets) s->sendBinary(frame);
    });

    auto stopDirectServer = [&] {
        std::lock_guard dlock(directServerMutex);
        directMdns.stop();
        if (directServer) {
            directServer->stop();
        }
        if (directThread.joinable()) directThread.join();
        directServer.reset();
        boundDirectPort = 0;
    };

    auto stopWgServer = [&] {
        std::lock_guard wlock(wgServerMutex);
        std::shared_ptr<wg::Runtime> rtToStop;
        {
            std::lock_guard lock(mutex);
            rtToStop = std::move(state.wgRuntime);
        }
        if (rtToStop) {
            rtToStop->stop();
            rtToStop.reset();
        }
        if (wgHttpServer) {
            wgHttpServer->stop();
        }
        if (wgHttpThread.joinable()) wgHttpThread.join();
        wgHttpServer.reset();
        state.wgHttpPort = 0;
    };

    auto applyWgConfigLocked = [&](const wg::WgConfig& next, bool persist, std::string* applyErr = nullptr) -> bool {
        std::shared_ptr<wg::Runtime> rtToStop;
        {
            std::lock_guard lock(mutex);
            rtToStop = std::move(state.wgRuntime);
        }
        if (rtToStop) {
            rtToStop->stop();
            rtToStop.reset();
        }
        if (wgHttpServer) {
            wgHttpServer->stop();
        }
        if (wgHttpThread.joinable()) wgHttpThread.join();
        wgHttpServer.reset();
        state.wgHttpPort = 0;

        wg::WgConfig cfg = next;
        if (cfg.enabled) {
            std::string keyErr;
            if (!wg::ensureWgKeys(cfg, &keyErr)) {
                std::lock_guard lock(mutex);
                wgError = keyErr.empty() ? "Invalid WireGuard configuration" : keyErr;
                if (applyErr) *applyErr = wgError;
                log::error("wg", "ensureWgKeys failed: " + wgError);
                return false;
            }
        }
        if (persist && !wg::saveWgConfig(cfg, applyErr)) {
            log::error("wg", "saveWgConfig failed: " + (applyErr && !applyErr->empty() ? *applyErr : std::string("unknown")));
            return false;
        }
        if (!cfg.enabled) {
            std::lock_guard lock(mutex);
            wgCfg = cfg;
            wgError.clear();
            log::info("wg", "disabled");
            return true;
        }

        auto srv = std::make_unique<http::Server>();
        if (!srv->wsaOk()) {
            std::string err = "Winsock initialization failed";
            if (applyErr) *applyErr = err;
            std::lock_guard lock(mutex);
            wgCfg = cfg;
            wgError = err;
            log::error("wg", err);
            return false;
        }
        registerWireGuardAuth(*srv, state);
        registerCommonRoutes(*srv, false, state, TransportMode::WireGuard);
        int localPort = srv->bind_to_any_port("127.0.0.1");
        if (localPort <= 0) {
            std::string err = "Could not bind internal WireGuard HTTP bridge";
            if (applyErr) *applyErr = err;
            std::lock_guard lock(mutex);
            wgCfg = cfg;
            wgError = err;
            log::error("wg", err);
            return false;
        }
        state.wgHttpPort = static_cast<uint16_t>(localPort);
        http::Server* rawSrv = srv.get();
        std::thread nextThread([rawSrv] { rawSrv->listen_after_bind(); });

        auto rt = std::make_shared<wg::Runtime>();
        wg::WgRuntimeOptions opts{};
        opts.localHttpTargetPort = state.wgHttpPort;
        opts.loopbackOnly = (options != nullptr);
        std::string rtErr;
        if (!rt->start(cfg, opts, &rtErr)) {
            srv->stop();
            if (nextThread.joinable()) nextThread.join();
            state.wgHttpPort = 0;
            std::lock_guard lock(mutex);
            wgCfg = cfg;
            wgError = rtErr.empty() ? "Could not start WireGuard runtime" : rtErr;
            if (applyErr) *applyErr = wgError;
            log::error("wg", "runtime start failed: " + wgError);
            return false;
        }

        {
            std::lock_guard lock(mutex);
            wgCfg = cfg;
            wgError.clear();
            state.wgRuntime = std::move(rt);
        }
        wgHttpServer = std::move(srv);
        wgHttpThread = std::move(nextThread);
        log::info("wg", "applied enabled=1 localHttpBridge=" + std::to_string(localPort));
        return true;
    };

    bool directFirewallSynced = true;
    auto applyDirectConfigLocked = [&](const DirectConfig& next, bool persist, std::string* applyErr = nullptr,
                                       std::vector<std::shared_ptr<Session>>* revoked = nullptr) -> bool {
        auto publishLocked = [&] {
            if (revoked && ((!next.enabled && directCfg.enabled) || next.token != directCfg.token)) {
                state.auth.resetSessions();
                for (auto it = sessions.begin(); it != sessions.end();) {
                    if (it->second.direct) {
                        revoked->push_back(std::move(it->second.session));
                        it = state.endSession(it);
                    } else ++it;
                }
            }
            directCfg = next;
            authFailures.clear();
        };
        auto syncDirectFirewall = [&](uint16_t port) -> bool {
            if (test || options) return true;
            if (ensureFirewallRules({}, port)) return true;
            if (!persist) return false;
            return requestElevatedFirewallSync();
        };
        if (!next.enabled) {
            if (persist && !saveDirectConfig(next, applyErr)) return false;
            if (directServer) directServer->stop();
            if (directThread.joinable()) directThread.join();
            directServer.reset();
            boundDirectPort = 0;
            directBindPending.store(false, std::memory_order_release);
            directFirewallSynced = syncDirectFirewall(0);
            {
                std::lock_guard lock(mutex);
                publishLocked();
                if (!directFirewallSynced && persist) {
                    directError = "Could not update Windows Firewall rule";
                    if (applyErr) *applyErr = directError;
                } else {
                    directError.clear();
                }
            }
            syncMdnsLocked();
            return directFirewallSynced || !persist;
        }
        if (next.hostKey.empty() || next.deviceId.empty()) {
            std::lock_guard lock(mutex);
            directError = "Could not load Direct identity";
            if (applyErr) *applyErr = directError;
            return false;
        }
        if (directServer && boundDirectPort == next.port) {
            if (persist && !saveDirectConfig(next, applyErr)) return false;
            directBindPending.store(false, std::memory_order_release);
            if (persist && !directFirewallSynced) {
                directFirewallSynced = syncDirectFirewall(next.port);
            }
            {
                std::lock_guard lock(mutex);
                publishLocked();
                if (!directFirewallSynced && persist) {
                    directError = "Could not update Windows Firewall rule for port " + std::to_string(next.port);
                    if (applyErr) *applyErr = directError;
                } else {
                    directError.clear();
                }
            }
            syncMdnsLocked();
            return directFirewallSynced || !persist;
        }

        auto srv = std::make_unique<http::Server>();
        if (!srv->wsaOk()) {
            std::string err = "Winsock initialization failed";
            if (applyErr) *applyErr = err;
            std::lock_guard lock(mutex);
            directError = err;
            return false;
        }
        registerDirectAuth(*srv, state);
        registerCommonRoutes(*srv, true, state);

        if (!srv->bind_to_port(options ? "127.0.0.1" : "0.0.0.0", next.port)) {
            std::string err = "Could not bind Direct Network port " + std::to_string(next.port);
            if (applyErr) *applyErr = err;
            std::lock_guard lock(mutex);
            directError = err;
            return false;
        }
        // Persist configuration before stopping the previous listener.
        if (persist && !saveDirectConfig(next, applyErr)) {
            srv->stop();
            return false;
        }
        if (directServer) directServer->stop();
        if (directThread.joinable()) directThread.join();
        directServer.reset();
        boundDirectPort = 0;
        http::Server* raw = srv.get();
        std::thread nextThread([raw] { raw->listen_after_bind(); });
        {
            std::lock_guard lock(mutex);
            publishLocked();
            directError.clear();
        }
        directServer = std::move(srv);
        boundDirectPort = next.port;
        {
            std::lock_guard lock(mutex);
            state.boundDirectPort = next.port;
        }
        directBindPending.store(false, std::memory_order_release);
        directThread = std::move(nextThread);
        syncMdnsLocked();
        directFirewallSynced = syncDirectFirewall(next.port);
        if (!directFirewallSynced && persist) {
            std::string err = "Could not update Windows Firewall rule for port " + std::to_string(next.port);
            if (applyErr) *applyErr = err;
            std::lock_guard lock(mutex);
            directError = err;
            return false;
        }
        return true;
    };

    registerCommonRoutes(server, false, state);
    registerPeersRoute(server, state, [&] {
        if (!test) updaterMgr.checkIfStale(resolvedLanguage(), skippedUpdateVersion());
    });
    server.Post("/api/settings", [&](const Req& r,Res& res){
        if (!state.local(r) || test) return replyError(res, "Local settings required", 403);
        auto bodyDoc = parseBody(r.body);
        if (!bodyDoc) return replyError(res, "Invalid JSON body", 400);
        auto body = bodyDoc.root();
        std::string saveErr;
        if (!saveSettings(body, &saveErr)) {
            return replyError(res, saveErr.empty() ? "Could not save settings" : saveErr, 400);
        }
        auto outDoc = MutJsonDoc::object();
        outDoc.root().set("ok", true);
        reply(res, outDoc);
    });
    server.Post("/api/direct", [&](const Req& r, Res& res){
        if (!state.local(r) || (test && !options)) return replyError(res, "Local access required.", 403);
        auto bodyDoc = parseBody(r.body);
        if (!bodyDoc) return replyError(res, "Invalid JSON body", 400);
        auto body = bodyDoc.root();
        if (!body.isObject()) return replyError(res, "Expected a JSON object", 400);
        std::vector<std::shared_ptr<Session>> revoked;
        {
            std::lock_guard dlock(directServerMutex);
            DirectConfig next;
            {
                std::lock_guard lock(mutex);
                next = directCfg;
            }
            if (body["enabled"].isBool())
                next.enabled = body.boolean("enabled");
            if (auto pv = body["port"]; !pv.isNull()) {
                if (!pv.isInt())
                    return replyError(res, "Direct port must be between 1024 and 65535 (excluding 7443 and 17581).", 400);
                int p = pv.i32();
                if (!isValidDirectPort(p))
                    return replyError(res, "Direct port must be between 1024 and 65535 (excluding 7443 and 17581).", 400);
                next.port = static_cast<uint16_t>(p);
            }
            if (body.boolean("rotateToken", false) || (next.enabled && next.token.empty())) {
                std::string tokErr;
                next.token = generateDirectToken(&tokErr);
                if (next.token.empty()) return replyError(res, tokErr.empty() ? "Failed to generate random token" : tokErr, 500);
            }
            std::string applyErr;
            const uint64_t t0 = GetTickCount64();
            const bool ok = applyDirectConfigLocked(next, !test, &applyErr, &revoked);
            log::info("direct", std::string("POST /api/direct enabled=") + (next.enabled ? "1" : "0") +
                                    " port=" + std::to_string(next.port) +
                                    " ok=" + (ok ? "1" : "0") +
                                    " revoked=" + std::to_string(revoked.size()) +
                                    " elapsed=" + std::to_string(GetTickCount64() - t0) + "ms" +
                                    (applyErr.empty() ? std::string() : (" err=" + applyErr)));
            if (!ok) {
                return replyError(res, applyErr.empty() ? "Could not apply Direct Network settings" : applyErr, 500);
            }
            std::lock_guard lock(mutex);
            reply(res, directStatusDoc(directCfg, directError, true));
        }
        // Release revoked Direct sessions after both locks.
    });
    server.Get("/api/wireguard", [&](const Req& r, Res& res) {
        if (!state.local(r) || (test && !options)) return replyError(res, "Local access required.", 403);
        auto doc = MutJsonDoc::object();
        std::lock_guard lock(mutex);
        writeWireGuardStatus(doc.root(), state, true);
        reply(res, doc);
    });
    server.Get("/api/wireguard/export", [&](const Req& r, Res& res) {
        if (!state.local(r) || (test && !options)) return replyError(res, "Local access required.", 403);
        bool includePriv = r.has_param("includePrivate") && r.get_param_value("includePrivate") == "1";
        wg::WgConfig cfgCopy;
        {
            std::lock_guard lock(mutex);
            cfgCopy = wgCfg;
        }
        wg::ensureWgKeys(cfgCopy);
        std::string conf = wg::exportWgConfText(cfgCopy, includePriv);
        if (conf.empty()) return replyError(res, "Could not export WireGuard configuration.", 400);
        res.set_content(std::move(conf), "text/plain; charset=utf-8");
    });
    server.Post("/api/wireguard", [&](const Req& r, Res& res) {
        if (!state.local(r) || (test && !options)) return replyError(res, "Local access required.", 403);
        auto bodyDoc = parseBody(r.body);
        if (!bodyDoc || !bodyDoc.root().isObject()) return replyError(res, "Invalid JSON body", 400);
        auto body = bodyDoc.root();
        std::vector<std::shared_ptr<Session>> revoked;
        {
            std::lock_guard wlock(wgServerMutex);
            wg::WgConfig prev;
            {
                std::lock_guard lock(mutex);
                prev = wgCfg;
            }
            wg::WgConfig next = prev;
            if (body.boolean("generateKeys", false)) {
                next.privateKey.clear();
                next.publicKey.clear();
                std::string kerr;
                if (!wg::ensureWgKeys(next, &kerr)) {
                    return replyError(res, kerr.empty() ? "Failed to generate WireGuard keys" : kerr, 500);
                }
            }
            if (body["importConf"].isString()) {
                std::string impErr;
                if (!wg::importWgConfText(body.str("importConf"), next, &impErr)) {
                    return replyError(res, impErr.empty() ? "Invalid WireGuard .conf" : impErr, 400);
                }
            }
            if (body["enabled"].isBool()) next.enabled = body.boolean("enabled");
            if (body["address"].isString()) {
                std::string addr = body.str("address");
                if (!addr.empty()) next.address = std::move(addr);
            }
            if (auto lp = body["listenPort"]; lp.isInt()) {
                int v = lp.i32();
                if (v < 0 || v > 65535) return replyError(res, "Invalid listenPort", 400);
                next.listenPort = static_cast<uint16_t>(v);
            }
            if (auto mtu = body["mtu"]; mtu.isInt()) {
                int v = mtu.i32();
                if (v < 576 || v > 1500) return replyError(res, "Invalid MTU (expected 576..1500)", 400);
                next.mtu = static_cast<uint16_t>(v);
            }
            if (body["enableRelayForwarding"].isBool()) {
                next.enableRelayForwarding = body.boolean("enableRelayForwarding");
            }
            if (auto ap = body["addPeer"]; ap.isObject()) {
                wg::WgPeerConfig p;
                p.name = ap.str("name");
                p.publicKey = ap.str("publicKey");
                p.presharedKey = ap.str("presharedKey");
                p.endpoint = ap.str("endpoint");
                p.persistentKeepalive = static_cast<uint16_t>(std::clamp(ap.i32("persistentKeepalive", 25), 0, 65535));
                ap["allowedIps"].forEachArray([&](JsonVal item) {
                    if (item.isString() && !item.str().empty()) p.allowedIps.push_back(item.str());
                });
                if (p.publicKey.empty()) return replyError(res, "Peer publicKey is required", 400);
                bool replaced = false;
                for (auto& existing : next.peers) {
                    if (existing.publicKey == p.publicKey) {
                        existing = p;
                        replaced = true;
                        break;
                    }
                }
                if (!replaced) next.peers.push_back(std::move(p));
            }
            if (body["removePeer"].isString()) {
                std::string target = body.str("removePeer");
                std::erase_if(next.peers, [&](const auto& p) {
                    return p.publicKey == target || (!p.name.empty() && p.name == target);
                });
            }
            if (!next.enabled && prev.enabled) {
                std::lock_guard lock(mutex);
                for (auto it = sessions.begin(); it != sessions.end();) {
                    if (it->second.mode == TransportMode::WireGuard) {
                        revoked.push_back(std::move(it->second.session));
                        it = state.endSession(it);
                    } else {
                        ++it;
                    }
                }
            }
            std::string applyErr;
            const uint64_t t0 = GetTickCount64();
            const bool ok = applyWgConfigLocked(next, !test, &applyErr);
            log::info("wg", std::string("POST /api/wireguard enabled=") + (next.enabled ? "1" : "0") +
                                " peers=" + std::to_string(next.peers.size()) +
                                " ok=" + (ok ? "1" : "0") +
                                " elapsed=" + std::to_string(GetTickCount64() - t0) + "ms" +
                                (applyErr.empty() ? std::string() : (" err=" + applyErr)));
            if (!ok) {
                auto doc = MutJsonDoc::object();
                std::lock_guard lock(mutex);
                writeWireGuardStatus(doc.root(), state, true);
                doc.root().set("error", applyErr.empty() ? "Could not apply WireGuard settings" : applyErr);
                return reply(res, doc, 400);
            }
            auto doc = MutJsonDoc::object();
            std::lock_guard lock(mutex);
            writeWireGuardStatus(doc.root(), state, true);
            reply(res, doc);
        }
    });
    if (state.port == 0) state.port = server.bind_to_any_port("127.0.0.1");
    else if (!server.bind_to_port("127.0.0.1", state.port)) state.port = -1;
    if (state.port <= 0) {
        if (errOut) *errOut = "TailRemote port is already in use";
        log::error("host", "failed to bind local API port");
        return false;
    }
    state.localHost = "127.0.0.1:" + std::to_string(state.port);
    log::info("host", "listening on " + state.localHost +
                          " directEnabled=" + (directCfg.enabled ? "1" : "0") +
                          " wgEnabled=" + (wgCfg.enabled ? "1" : "0"));
    if (!test && directCfg.enabled) {
        std::lock_guard dlock(directServerMutex);
        std::string initDirErr;
        if (!applyDirectConfigLocked(directCfg, false, &initDirErr)) {
            directBindPending.store(true, std::memory_order_release);
            log::warn("direct", "initial bind deferred: " + (initDirErr.empty() ? std::string("unknown") : initDirErr));
        }
    }
    if (!test && wgCfg.enabled) {
        std::lock_guard wlock(wgServerMutex);
        std::string initWgErr;
        if (!applyWgConfigLocked(wgCfg, false, &initWgErr)) {
            log::warn("wg", "initial start failed: " + (initWgErr.empty() ? std::string("unknown") : initWgErr));
        }
    }
    rtc.startHevcProbe();
    if (test) refresh();
    std::jthread maintenance([&](std::stop_token stop){
        if (!test && !stop.stop_requested() && !quitting) refresh();
        unsigned ticks = 0;
        bool powerActive = false;
        while (!stop.stop_requested() && !quitting) {
            Sleep(200);
            bool hasSessions = false;
            if (++ticks % 5 == 0) {
                std::vector<std::shared_ptr<Session>> expired;
                std::vector<uint16_t> expiredWgPorts;
                bool shouldRestore = false;
                {
                    std::lock_guard lock(mutex);
                    for (const auto& [k, active] : sessions) {
                        recordSessionDiagLocked(state, active.session->diagnostics());
                    }
                    for (auto it = sessions.begin(); it != sessions.end(); ) {
                        if (it->second.session->expired()) {
                            if (it->second.wgRtcPort > 0) expiredWgPorts.push_back(it->second.wgRtcPort);
                            expired.push_back(std::move(it->second.session));
                            it = state.endSession(it);
                        } else {
                            ++it;
                        }
                    }
                    hasSessions = !sessions.empty();
                    if (restorePending && sessions.empty()) {
                        auto now=Clock::now();
                        if (!idleSince) idleSince=now;
                        if (now-*idleSince >= std::chrono::seconds(3)) {
                            shouldRestore = true;
                        }
                    }
                }
                if (shouldRestore) {
                    std::lock_guard modeLock(state.displayModeMutex);
                    std::lock_guard lock(mutex);
                    if (restorePending && sessions.empty() &&
                        idleSince && (Clock::now() - *idleSince >= std::chrono::seconds(3))) {
                        restorePending = !restoreModes();
                        idleSince = Clock::now();
                    }
                }
                if (!expiredWgPorts.empty()) {
                    std::shared_ptr<wg::Runtime> wgRt;
                    {
                        std::lock_guard lock(mutex);
                        wgRt = state.wgRuntime;
                    }
                    if (wgRt) {
                        for (uint16_t p : expiredWgPorts) wgRt->unregisterSessionUdpPort(p);
                    }
                }
                // Release expired sessions outside `mutex`.
            } else {
                std::lock_guard lock(mutex);
                hasSessions = !sessions.empty();
            }
            if (hasSessions != powerActive) {
                powerActive = hasSessions;
                if (powerActive) {
                    transfer.syncSequence();
                    if (!test) updaterMgr.checkIfStale(resolvedLanguage(), skippedUpdateVersion());
                }
                SetThreadExecutionState(powerActive
                    ? (ES_CONTINUOUS | ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED)
                    : ES_CONTINUOUS);
            }
            if (!test && directBindPending.load(std::memory_order_acquire) && ticks % 10 == 0) {
                std::lock_guard dlock(directServerMutex);
                DirectConfig retryCfg;
                {
                    std::lock_guard lock(mutex);
                    retryCfg = directCfg;
                }
                if (!retryCfg.enabled) {
                    directBindPending.store(false, std::memory_order_release);
                } else if (!directServer || boundDirectPort != retryCfg.port) {
                    applyDirectConfigLocked(retryCfg, false);
                } else {
                    directBindPending.store(false, std::memory_order_release);
                }
            }
            if (!test && ticks % 25 == 0) {
                settings::refreshLocalKeyAcl({}, true);
            }
            if (!test && ticks == 75 && !rtc.hevcSupported()) {
                HRESULT hrCom = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
                rtc.ensureHevcSupported();
                if (SUCCEEDED(hrCom)) CoUninitialize();
            }
            if (hasSessions && ticks % 2 == 0) {
                if (auto event = transfer.pollClipboard()) {
                    std::vector<std::shared_ptr<Session>> targets;
                    {
                        std::lock_guard lock(mutex);
                        targets.reserve(sessions.size());
                        for (const auto& [k, active] : sessions) targets.push_back(active.session);
                    }
                    for (const auto& s : targets) s->sendBinary(*event);
                }
            }
            if (ticks % 100 == 0) expireAuthFailures(state);
            bool online = false;
            {
                std::lock_guard lock(mutex);
                online = !net.authority.empty();
            }
            if ((online && ticks % 100 == 0) || (!online && ticks % 40 == 0)) refresh();
        }
        if (powerActive) SetThreadExecutionState(ES_CONTINUOUS);
        server.stop();
    });
    if (options && options->listening) options->listening(state.port);
    server.listen_after_bind();
    log::info("host", "HTTP server loop returned; shutting down");
    stopWgServer();
    stopDirectServer();
    if (state.lanMdnsBrowser) {
        state.lanMdnsBrowser->stop();
        state.lanMdnsBrowser.reset();
    }
    maintenance.request_stop();
    maintenance.join();
    directMdns.stop();
    updaterMgr.setOnStateChanged(nullptr);
    sessions.clear();
    if (state.physicalModes) restoreModes();
    return true;
}
}
