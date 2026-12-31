#include <winsock2.h>
#include "HostInternal.h"
#include "Log.h"
#include "WinFs.h"
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <winsvc.h>
#include <algorithm>
#include <cctype>
#include <vector>

namespace tv::host_detail {
using Clock = std::chrono::steady_clock;

static std::string trim(std::string s) {
    auto start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return {};
    return s.substr(start, s.find_last_not_of(" \t\r\n") - start + 1);
}
std::string peerIP(const Req& req) {
    auto chain = req.get_header_value("X-Forwarded-For");
    auto pos = chain.find_last_of(',');
    if (pos != std::string::npos) chain.erase(0, pos + 1);
    return trim(chain);
}
namespace {
bool isLoopbackPeerSystemTailscaled(int clientPort, int serverPort) {
    if (clientPort <= 0 || clientPort > 65535 || serverPort <= 0 || serverPort > 65535) return false;
    ULONG size = 0;
    if (GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) !=
            ERROR_INSUFFICIENT_BUFFER ||
        size == 0) {
        return false;
    }
    std::vector<BYTE> buf(size);
    if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) != NO_ERROR) {
        return false;
    }
    const auto* table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
    const DWORD loopbackNet = htonl(INADDR_LOOPBACK);
    const u_short clientPortNet = htons(static_cast<u_short>(clientPort));
    const u_short serverPortNet = htons(static_cast<u_short>(serverPort));
    DWORD peerPid = 0;
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const auto& row = table->table[i];
        if (row.dwLocalAddr == loopbackNet && row.dwRemoteAddr == loopbackNet &&
            static_cast<u_short>(row.dwLocalPort) == clientPortNet &&
            static_cast<u_short>(row.dwRemotePort) == serverPortNet) {
            peerPid = row.dwOwningPid;
            break;
        }
    }
    if (peerPid == 0) return false;

    // Query SCM for the running Tailscale service PID first.
    DWORD servicePid = 0;
    if (SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)) {
        if (SC_HANDLE svc = OpenServiceW(scm, L"Tailscale", SERVICE_QUERY_STATUS)) {
            SERVICE_STATUS_PROCESS ssp{};
            DWORD needed = 0;
            if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp),
                                     sizeof(ssp), &needed) &&
                ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId != 0) {
                servicePid = ssp.dwProcessId;
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
    if (servicePid != 0 && servicePid == peerPid) return true;

    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, peerPid);
    if (!proc) {
        // Match LocalSystem tailscaled.exe child workers of the SCM service PID.
        if (GetLastError() != ERROR_ACCESS_DENIED || servicePid == 0) return false;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return false;
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        bool matchedSubproc = false;
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.th32ProcessID == peerPid) {
                    matchedSubproc = (pe.th32ParentProcessID == servicePid &&
                                      _wcsicmp(pe.szExeFile, L"tailscaled.exe") == 0);
                    break;
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
        return matchedSubproc;
    }
    wchar_t imgBuf[MAX_PATH]{};
    DWORD imgLen = ARRAYSIZE(imgBuf);
    bool imageOk = false;
    if (QueryFullProcessImageNameW(proc, 0, imgBuf, &imgLen)) {
        auto imgName = fs::filename(std::wstring_view(imgBuf, imgLen));
        imageOk = (_wcsicmp(imgName.c_str(), L"tailscaled.exe") == 0);
    }
    bool isSystem = false;
    if (imageOk) {
        HANDLE tok = nullptr;
        if (OpenProcessToken(proc, TOKEN_QUERY, &tok)) {
            DWORD tokSize = 0;
            GetTokenInformation(tok, TokenUser, nullptr, 0, &tokSize);
            if (tokSize > 0) {
                std::vector<BYTE> tokBuf(tokSize);
                if (GetTokenInformation(tok, TokenUser, tokBuf.data(), tokSize, &tokSize)) {
                    const auto* user = reinterpret_cast<const TOKEN_USER*>(tokBuf.data());
                    isSystem = user->User.Sid && IsWellKnownSid(user->User.Sid, WinLocalSystemSid);
                }
            }
            CloseHandle(tok);
        }
    }
    CloseHandle(proc);
    return imageOk && isSystem;
}

}

bool checkBodyLimit(const Req& r, Res& res) {
    if (r.method == "GET" || r.method == "HEAD" || r.path == "/api/files/upload") return true;
    if (r.has_header("Transfer-Encoding") && !trim(r.get_header_value("Transfer-Encoding")).empty()) {
        replyError(res, "Chunked transfer encoding is not supported on this endpoint", 411);
        return false;
    }
    const size_t limit = r.path == "/api/clipboard" ? (4 * 1024 * 1024) : (512 * 1024);
    if (r.contentLength > limit) {
        replyError(res, "Request body too large", 413);
        return false;
    }
    return true;
}

void registerTailnetAuth(http::Server& server, HostState& state) {
    server.set_pre_routing_handler([&state](const Req& r, Res& res) {
        bool hostLocal = state.local(r);
        auto host = r.get_header_value("Host");
        bool allowed = hostLocal;
        if (!allowed && !state.test && !r.has_header("Tailscale-Funnel-Request")) {
            const bool proxyOk = state.tailscaleProxyVerifier
                ? state.tailscaleProxyVerifier(r.remote_port, state.port)
                : isLoopbackPeerSystemTailscaled(r.remote_port, state.port);
            if (proxyOk) {
                std::lock_guard lock(state.mutex);
                if (host == state.net.authority && !host.empty()) {
                    auto ip = peerIP(r);
                    if (!ip.empty()) {
                        if (std::find(state.net.selfIps.begin(), state.net.selfIps.end(), ip) != state.net.selfIps.end()) {
                            allowed = true;
                        } else {
                            for (const auto& p : state.net.peers)
                                if (std::find(p.ips.begin(), p.ips.end(), ip) != p.ips.end()) {allowed = true; break;}
                        }
                    }
                }
            }
        }
        if (!allowed || r.has_header("Tailscale-Funnel-Request") ||
            (r.method != "GET" && r.method != "HEAD" && r.get_header_value("Origin") != (hostLocal ? "http://" : "https://") + host)) {
            if (!state.test && (r.path == "/api/status" || r.path == "/api/wireguard" || r.path == "/api/direct")) {
                static std::atomic<uint64_t> lastAuthWarnMs{0};
                const uint64_t now = GetTickCount64();
                const uint64_t prev = lastAuthWarnMs.load(std::memory_order_relaxed);
                if (prev == 0 || (now - prev) >= 5000ULL) {
                    lastAuthWarnMs.store(now, std::memory_order_relaxed);
                    log::warn("auth", "tailnet pre-route rejected (403): path=" + r.path +
                                          " method=" + r.method + " hostLocal=" + (hostLocal ? "1" : "0") +
                                          " allowed=" + (allowed ? "1" : "0"));
                }
            }
            replyError(res, "Private same-origin connection required", 403);
            return http::Server::HandlerResponse::Handled;
        }
        if (!checkBodyLimit(r, res)) {
            return http::Server::HandlerResponse::Handled;
        }
        return http::Server::HandlerResponse::Unhandled;
    });
}

static bool originMatches(const std::string& actual, const std::string& expected) {
    return !actual.empty() && _stricmp(actual.c_str(), expected.c_str()) == 0;
}

void registerWireGuardAuth(http::Server& srv, HostState& state) {
    srv.set_pre_routing_handler([&state](const Req& r, Res& res) {
        std::shared_ptr<wg::Runtime> wgRt;
        {
            std::lock_guard lock(state.mutex);
            wgRt = state.wgRuntime;
        }
        if (r.remote_addr != "127.0.0.1" || !wgRt ||
            !wgRt->lookupInboundPeer(r.remote_port)) {
            replyError(res, "WireGuard peer authentication required.", 403);
            return http::Server::HandlerResponse::Handled;
        }
        if (r.path == "/api/direct" || r.path == "/api/wireguard" ||
            r.path == "/api/wireguard/export" || r.path == "/api/settings" ||
            r.path == "/api/peers") {
            replyError(res, "Local access required.", 403);
            return http::Server::HandlerResponse::Handled;
        }
        auto host = r.get_header_value("Host");
        if (host.empty() || r.has_header("Tailscale-Funnel-Request")) {
            replyError(res, "WireGuard connection required.", 403);
            return http::Server::HandlerResponse::Handled;
        }
        if (r.method != "GET" && r.method != "HEAD") {
            const std::string origin = "http://" + host;
            if (!originMatches(r.get_header_value("Origin"), origin)) {
                replyError(res, "Open this action from TailRemote.", 403);
                return http::Server::HandlerResponse::Handled;
            }
            if (!checkBodyLimit(r, res)) {
                return http::Server::HandlerResponse::Handled;
            }
        }
        return http::Server::HandlerResponse::Unhandled;
    });
}

void expireAuthFailures(HostState& state) {
    const auto now = Clock::now();
    std::lock_guard lock(state.mutex);
    for (auto it = state.authFailures.byPeer.begin(); it != state.authFailures.byPeer.end();) {
        std::erase_if(it->second, [&](const auto& t) { return now - t >= std::chrono::seconds(60); });
        if (it->second.empty()) it = state.authFailures.byPeer.erase(it);
        else ++it;
    }
}
} // namespace tv::host_detail
