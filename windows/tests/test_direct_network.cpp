#include "cli/CliInternal.h"
#include "DirectNetwork.h"
#include "mdns/DirectMdns.h"
#include "mdns/DirectMdnsBrowser.h"
#include "updater/Updater.h"
#include "SettingsStore.h"
#include "WinFs.h"
#include <winsock2.h>
#include <windns.h>
#include <aclapi.h>
#include <sddl.h>
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <string>

using namespace tv;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::fprintf(stderr, "FAIL: %s (%s:%d)\n", #cond, __FILE__, __LINE__); \
            return 1;                                                        \
        }                                                                    \
    } while (0)

int main() {
    // 1. Excluded IPv4 ranges (loopback, link-local, RFC 2544 benchmark/proxy TUN 198.18.0.0/15)
    CHECK(isExcludedDirectIPv4("127.0.0.1"));
    CHECK(isExcludedDirectIPv4("169.254.1.2"));
    CHECK(isExcludedDirectIPv4("198.18.0.1"));
    CHECK(isExcludedDirectIPv4("198.19.255.254"));

    CHECK(!isExcludedDirectIPv4("198.17.255.254"));
    CHECK(!isExcludedDirectIPv4("198.20.0.1"));
    CHECK(!isExcludedDirectIPv4("198.180.1.1"));
    CHECK(!isExcludedDirectIPv4("192.168.1.10"));
    CHECK(!isExcludedDirectIPv4("100.64.0.1"));

    // 2. Link-local IPv4 host resolution (RFC 3927 169.254.0.0/16)
    CHECK(isLinkLocalDirectIPv4("169.254.1.2"));
    CHECK(!isLinkLocalDirectIPv4("192.168.1.2"));

    DirectInterface wlan{"WLAN", "192.168.1.20", "LAN \xC2\xB7 192.168.1.20"};
    DirectInterface llEth{"Ethernet", "169.254.10.20", "Ethernet \xC2\xB7 169.254.10.20"};
    DirectInterface llAlt{"Ethernet 2", "169.254.88.5", "Ethernet 2 \xC2\xB7 169.254.88.5"};
    const std::vector<DirectInterface> active{wlan};
    const std::vector<DirectInterface> emptyActive{};
    const std::vector<DirectInterface> linkLocal{llEth, llAlt};
    const std::vector<DirectInterface> emptyLinkLocal{};

    // Explicit local 169.254.x.x Host header matches active local link-local interface
    CHECK(resolveDirectHostIP("169.254.10.20:7444", "169.254.42.9", active, linkLocal) == "169.254.10.20");
    CHECK(resolveDirectHostIP("[::ffff:169.254.10.20]:7444", "::ffff:169.254.42.9", active, linkLocal) == "169.254.10.20");
    CHECK(resolveDirectHostIP("169.254.88.5:7444", "169.254.42.9", active, linkLocal) == "169.254.88.5");
    CHECK(resolveDirectHostIP("169.254.10.20:7444", "169.254.42.9", emptyActive, linkLocal) == "169.254.10.20");

    // Link-local peer with non-IP Host header resolves to local link-local interface (/24 preferred, then /16)
    CHECK(resolveDirectHostIP("host.local:7444", "169.254.88.99", active, linkLocal) == "169.254.88.5");
    CHECK(resolveDirectHostIP("host.local:7444", "::ffff:169.254.88.99", active, linkLocal) == "169.254.88.5");
    CHECK(resolveDirectHostIP("host.local:7444", "169.254.42.9", active, linkLocal) == "169.254.10.20");
    CHECK(resolveDirectHostIP("host.local:7444", "169.254.42.9", emptyActive, linkLocal) == "169.254.10.20");

    // Spoofed/non-local 169.254.x.x Host header is rejected
    CHECK(resolveDirectHostIP("169.254.99.99:7444", "192.168.1.55", active, linkLocal) == "192.168.1.20");
    CHECK(resolveDirectHostIP("169.254.99.99:7444", "192.168.1.55", emptyActive, linkLocal).empty());
    CHECK(resolveDirectHostIP("169.254.10.20:7444", "192.168.1.55", active, emptyLinkLocal) == "192.168.1.20");

    // Normal non-link-local requests never fall back to link-local interfaces
    CHECK(resolveDirectHostIP("192.168.1.20:7444", "192.168.1.55", active, linkLocal) == "192.168.1.20");
    CHECK(resolveDirectHostIP("host.local:7444", "192.168.1.55", emptyActive, linkLocal).empty());

    // 3. Per-boot local management key persistence & safe removal
    {
        wchar_t tempRoot[MAX_PATH]{};
        DWORD n = GetTempPathW(ARRAYSIZE(tempRoot), tempRoot);
        CHECK(n > 0 && n < ARRAYSIZE(tempRoot));
        const std::wstring dir = fs::join(tempRoot, L"tr-local-key-test-" + std::to_wstring(GetCurrentProcessId()));
        const std::wstring keyPath = fs::join(dir, L"local.key");
        const std::string keyA = settings::generateLocalKey();
        const std::string keyB = settings::generateLocalKey();
        CHECK(settings::isValidLocalKey(keyA));
        CHECK(settings::isValidLocalKey(keyB));
        CHECK(keyA != keyB);
        CHECK(!settings::isValidLocalKey("short"));
        CHECK(settings::writeLocalKey(keyA, keyPath));
        CHECK(settings::readLocalKey(keyPath) == keyA);
        CHECK(settings::writeLocalKey(keyB, keyPath));
        CHECK(settings::readLocalKey(keyPath) == keyB);

        auto applyTestSddl = [](const std::wstring& target, const wchar_t* sddl) -> bool {
            PSECURITY_DESCRIPTOR sd = nullptr;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr) || !sd) {
                return false;
            }
            PACL dacl = nullptr;
            BOOL present = FALSE, defaulted = FALSE;
            bool ok = GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present && dacl &&
                      SetNamedSecurityInfoW(const_cast<LPWSTR>(target.c_str()), SE_FILE_OBJECT,
                                            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                            nullptr, nullptr, dacl, nullptr) == ERROR_SUCCESS;
            LocalFree(sd);
            return ok;
        };

        // Pre-login SYSTEM/Admins-only ACL followed by post-login refresh grants active user access.
        CHECK(applyTestSddl(dir, L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
        CHECK(applyTestSddl(keyPath, L"D:P(A;;FA;;;SY)(A;;FA;;;BA)"));
        CHECK(settings::refreshLocalKeyAcl(keyPath));
        CHECK(settings::verifyLocalKeyAcl(dir, true));
        CHECK(settings::verifyLocalKeyAcl(keyPath, true));
        CHECK(settings::readLocalKey(keyPath) == keyB);

        // Unauthorized Users read ACE is rejected by read+write ACL verification and repaired on refresh.
        CHECK(applyTestSddl(keyPath, L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)"));
        CHECK(settings::verifyLocalKeyAcl(keyPath, false));
        CHECK(!settings::verifyLocalKeyAcl(keyPath, true));
        CHECK(settings::refreshLocalKeyAcl(keyPath));
        CHECK(settings::verifyLocalKeyAcl(keyPath, true));

        settings::removeLocalKey(keyA, keyPath);
        CHECK(settings::readLocalKey(keyPath) == keyB);
        settings::removeLocalKey(keyB, keyPath);
        CHECK(settings::readLocalKey(keyPath).empty());
        RemoveDirectoryW(dir.c_str());
    }

    // 4. Direct Network mDNS TXT contract and live Windows DNS-SD publish/resolve/withdraw
    {
        auto props = buildDirectMdnsTxtProperties("Workstation", "192.168.1.42", 7444, "http");
        CHECK(props.size() == 5);
        CHECK(props[0].first == "name" && props[0].second == "Workstation");
        CHECK(props[1].first == "os" && props[1].second == "Windows");
        CHECK(props[2].first == "host" && props[2].second == "192.168.1.42");
        CHECK(props[3].first == "port" && props[3].second == "7444");
        CHECK(props[4].first == "scheme" && props[4].second == "http");
        for (const auto& [k, v] : props) {
            CHECK(k != "token");
        }
        CHECK(buildDirectMdnsInstanceName("My.PC") == L"My-PC._tailremote._tcp.local");

        const std::string instanceLabel = "TailRemoteTest-" + std::to_string(GetCurrentProcessId());
        const std::wstring expectedInstance = buildDirectMdnsInstanceName(instanceLabel);

        DirectMdnsAdvertiser adv;
        CHECK(!adv.isAdvertising());
        const bool started = adv.start(instanceLabel, "192.168.1.42", 17444, "http");
        CHECK(started);
        CHECK(adv.isAdvertising());

        struct ResolveResult {
            bool matched = false;
            bool sawOsWindows = false;
            bool sawPort = false;
            bool sawToken = false;
        };
        auto resolveInstance = [&](const std::wstring& fullName, ResolveResult& out) -> bool {
            HMODULE dnsapi = GetModuleHandleW(L"dnsapi.dll");
            if (!dnsapi) dnsapi = LoadLibraryW(L"dnsapi.dll");
            if (!dnsapi) return false;
            using FnResolve = DNS_STATUS(WINAPI*)(PDNS_SERVICE_RESOLVE_REQUEST, PDNS_SERVICE_CANCEL);
            using FnResolveCancel = DNS_STATUS(WINAPI*)(PDNS_SERVICE_CANCEL);
            using FnFree = VOID(WINAPI*)(PDNS_SERVICE_INSTANCE);
            auto fnResolve = reinterpret_cast<FnResolve>(GetProcAddress(dnsapi, "DnsServiceResolve"));
            auto fnCancel = reinterpret_cast<FnResolveCancel>(GetProcAddress(dnsapi, "DnsServiceResolveCancel"));
            auto fnFree = reinterpret_cast<FnFree>(GetProcAddress(dnsapi, "DnsServiceFreeInstance"));
            if (!fnResolve || !fnCancel || !fnFree) return false;

            struct ResolveState {
                HANDLE event = nullptr;
                FnFree freeFn = nullptr;
                DNS_SERVICE_CANCEL cancel{};
                std::atomic<bool> matched{false};
                std::atomic<bool> sawOsWindows{false};
                std::atomic<bool> sawPort{false};
                std::atomic<bool> sawToken{false};
                std::atomic<int> refs{2};

                void release() {
                    if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                        if (event) CloseHandle(event);
                        delete this;
                    }
                }

                static VOID WINAPI callback(DWORD status, PVOID ctx, PDNS_SERVICE_INSTANCE inst) {
                    auto* s = static_cast<ResolveState*>(ctx);
                    if (status == ERROR_SUCCESS && inst) {
                        s->matched.store(true, std::memory_order_release);
                        for (DWORD i = 0; i < inst->dwPropertyCount; ++i) {
                            if (!inst->keys[i] || !inst->values[i]) continue;
                            std::wstring k(inst->keys[i]);
                            std::wstring v(inst->values[i]);
                            if (k == L"os" && v == L"Windows") s->sawOsWindows.store(true, std::memory_order_release);
                            if (k == L"port" && v == L"17444") s->sawPort.store(true, std::memory_order_release);
                            if (k == L"token") s->sawToken.store(true, std::memory_order_release);
                        }
                        if (s->freeFn) s->freeFn(inst);
                    }
                    if (s->event) SetEvent(s->event);
                    s->release();
                }
            };

            auto* st = new ResolveState();
            st->event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            st->freeFn = fnFree;

            DNS_SERVICE_RESOLVE_REQUEST rreq{};
            rreq.Version = DNS_QUERY_REQUEST_VERSION1;
            rreq.InterfaceIndex = 0;
            rreq.QueryName = const_cast<PWSTR>(fullName.c_str());
            rreq.pResolveCompletionCallback = ResolveState::callback;
            rreq.pQueryContext = st;

            DNS_STATUS rc = fnResolve(&rreq, &st->cancel);
            if (rc == DNS_REQUEST_PENDING) {
                if (st->event && WaitForSingleObject(st->event, 3000) != WAIT_OBJECT_0) {
                    fnCancel(&st->cancel);
                    WaitForSingleObject(st->event, 1000);
                }
                out.matched = st->matched.load(std::memory_order_acquire);
                out.sawOsWindows = st->sawOsWindows.load(std::memory_order_acquire);
                out.sawPort = st->sawPort.load(std::memory_order_acquire);
                out.sawToken = st->sawToken.load(std::memory_order_acquire);
                st->release();
            } else {
                out.matched = st->matched.load(std::memory_order_acquire);
                out.sawOsWindows = st->sawOsWindows.load(std::memory_order_acquire);
                out.sawPort = st->sawPort.load(std::memory_order_acquire);
                out.sawToken = st->sawToken.load(std::memory_order_acquire);
                st->release();
                st->release();
            }
            return out.matched;
        };

        ResolveResult rctx{};
        CHECK(resolveInstance(expectedInstance, rctx));
        CHECK(rctx.sawOsWindows);
        CHECK(rctx.sawPort);
        CHECK(!rctx.sawToken);

        adv.stop();
        CHECK(!adv.isAdvertising());

        bool directCleared = false;
        for (int attempt = 0; attempt < 40; ++attempt) {
            ResolveResult afterCtx{};
            if (!resolveInstance(expectedInstance, afterCtx)) {
                directCleared = true;
                break;
            }
            Sleep(50);
        }
        CHECK(directCleared);

        const std::string devId1 = settings::loadOrCreateDeviceId();
        CHECK(settings::isValidDeviceId(devId1));
        CHECK(settings::loadOrCreateDeviceId() == devId1);

        const std::string serveUrl = "https://win-box.tail1234.ts.net:7443";
        auto tsProps = buildDirectMdnsTxtProperties("Workstation", {}, 7443, {}, serveUrl);
        CHECK(tsProps.size() == 3);
        CHECK(tsProps[0].first == "name" && tsProps[0].second == "Workstation");
        CHECK(tsProps[1].first == "os" && tsProps[1].second == "Windows");
        CHECK(tsProps[2].first == "url" && tsProps[2].second == serveUrl);
        for (const auto& [k, v] : tsProps) {
            CHECK(k != "host" && k != "port" && k != "scheme" && k != "token");
        }

        const std::string hostKey(43, 'K');
        auto dualProps = buildDirectMdnsTxtProperties("Workstation", "192.168.1.42", 7444, "http", serveUrl,
                                                       "dev-win-0123456789", hostKey);
        CHECK(dualProps.size() == 8);
        CHECK(std::find(dualProps.begin(), dualProps.end(), std::make_pair(std::string("k"), hostKey)) != dualProps.end());
        bool sawDualUrl = false, sawDualHost = false, sawDualPort = false, sawDualScheme = false, sawDualId = false;
        for (const auto& [k, v] : dualProps) {
            if (k == "url" && v == serveUrl) sawDualUrl = true;
            if (k == "host" && v == "192.168.1.42") sawDualHost = true;
            if (k == "port" && v == "7444") sawDualPort = true;
            if (k == "scheme" && v == "http") sawDualScheme = true;
            if (k == "id" && v == "dev-win-0123456789") sawDualId = true;
            CHECK(k != "token");
        }
        CHECK(sawDualUrl && sawDualHost && sawDualPort && sawDualScheme && sawDualId);

        const std::string tsLabel = "TailRemoteTS-" + std::to_string(GetCurrentProcessId());
        const std::wstring tsExpected = buildDirectMdnsInstanceName(tsLabel);
        CHECK(adv.start(tsLabel, {}, 7443, {}, serveUrl, devId1));
        CHECK(adv.isAdvertising());

        auto resolveTailscale = [&](const std::wstring& fullName) -> bool {
            HMODULE dnsapi = GetModuleHandleW(L"dnsapi.dll");
            if (!dnsapi) dnsapi = LoadLibraryW(L"dnsapi.dll");
            if (!dnsapi) return false;
            using FnResolve = DNS_STATUS(WINAPI*)(PDNS_SERVICE_RESOLVE_REQUEST, PDNS_SERVICE_CANCEL);
            using FnResolveCancel = DNS_STATUS(WINAPI*)(PDNS_SERVICE_CANCEL);
            using FnFree = VOID(WINAPI*)(PDNS_SERVICE_INSTANCE);
            auto fnResolve = reinterpret_cast<FnResolve>(GetProcAddress(dnsapi, "DnsServiceResolve"));
            auto fnCancel = reinterpret_cast<FnResolveCancel>(GetProcAddress(dnsapi, "DnsServiceResolveCancel"));
            auto fnFree = reinterpret_cast<FnFree>(GetProcAddress(dnsapi, "DnsServiceFreeInstance"));
            if (!fnResolve || !fnCancel || !fnFree) return false;

            struct TsState {
                HANDLE event = nullptr;
                FnFree freeFn = nullptr;
                std::wstring expectedId;
                DNS_SERVICE_CANCEL cancel{};
                std::atomic<bool> ok{false};
                std::atomic<int> refs{2};
                void release() {
                    if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                        if (event) CloseHandle(event);
                        delete this;
                    }
                }
                static VOID WINAPI cb(DWORD status, PVOID ctx, PDNS_SERVICE_INSTANCE inst) {
                    auto* s = static_cast<TsState*>(ctx);
                    if (status == ERROR_SUCCESS && inst) {
                        bool sawOs = false, sawUrl = false, sawId = false, sawBad = false;
                        for (DWORD i = 0; i < inst->dwPropertyCount; ++i) {
                            if (!inst->keys[i] || !inst->values[i]) continue;
                            std::wstring k(inst->keys[i]);
                            std::wstring v(inst->values[i]);
                            if (k == L"os" && v == L"Windows") sawOs = true;
                            if (k == L"url" && v == L"https://win-box.tail1234.ts.net:7443") sawUrl = true;
                            if (k == L"id" && v == s->expectedId) sawId = true;
                            if (k == L"host" || k == L"port" || k == L"scheme" || k == L"token") sawBad = true;
                        }
                        if (inst->wPort == 7443 && sawOs && sawUrl && sawId && !sawBad) {
                            s->ok.store(true, std::memory_order_release);
                        }
                        if (s->freeFn) s->freeFn(inst);
                    }
                    if (s->event) SetEvent(s->event);
                    s->release();
                }
            };

            auto* st = new TsState();
            st->event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            st->freeFn = fnFree;
            st->expectedId.assign(devId1.begin(), devId1.end());

            DNS_SERVICE_RESOLVE_REQUEST rreq{};
            rreq.Version = DNS_QUERY_REQUEST_VERSION1;
            rreq.InterfaceIndex = 0;
            rreq.QueryName = const_cast<PWSTR>(fullName.c_str());
            rreq.pResolveCompletionCallback = TsState::cb;
            rreq.pQueryContext = st;

            bool ok = false;
            DNS_STATUS rc = fnResolve(&rreq, &st->cancel);
            if (rc == DNS_REQUEST_PENDING) {
                if (st->event && WaitForSingleObject(st->event, 3000) != WAIT_OBJECT_0) {
                    fnCancel(&st->cancel);
                    WaitForSingleObject(st->event, 1000);
                }
                ok = st->ok.load(std::memory_order_acquire);
                st->release();
            } else {
                ok = st->ok.load(std::memory_order_acquire);
                st->release();
                st->release();
            }
            return ok;
        };

        CHECK(resolveTailscale(tsExpected));
        adv.stop();
        CHECK(!adv.isAdvertising());
        bool tsCleared = false;
        for (int attempt = 0; attempt < 20; ++attempt) {
            if (!resolveTailscale(tsExpected)) {
                tsCleared = true;
                break;
            }
            Sleep(100);
        }
        CHECK(tsCleared);
    }

    {
        auto emptyDoc = JsonDoc::parse("{}");
        auto unsetNoTS = parseDirectConfig(emptyDoc.root(), false);
        CHECK(unsetNoTS.enabled);
        CHECK(unsetNoTS.port == DirectConfig::kDefaultPort);

        auto unsetWithTS = parseDirectConfig(emptyDoc.root(), true);
        CHECK(!unsetWithTS.enabled);
        CHECK(unsetWithTS.port == DirectConfig::kDefaultPort);

        auto missingBoolDoc = JsonDoc::parse(R"({"directNetwork":{"port":8444}})");
        CHECK(parseDirectConfig(missingBoolDoc.root(), false).enabled);
        CHECK(!parseDirectConfig(missingBoolDoc.root(), true).enabled);

        auto explicitFalseDoc = JsonDoc::parse(R"({"directNetwork":{"enabled":false,"port":7444,"token":"A3K9M7"}})");
        auto explicitFalseNoTS = parseDirectConfig(explicitFalseDoc.root(), false);
        CHECK(!explicitFalseNoTS.enabled);
        CHECK(explicitFalseNoTS.token == "A3K9M7");

        auto partialFalseDoc = JsonDoc::parse(R"({"directNetwork":{"enabled":false}})");
        auto partialFalseNoTS = parseDirectConfig(partialFalseDoc.root(), false);
        CHECK(!partialFalseNoTS.enabled);
        CHECK(partialFalseNoTS.port == DirectConfig::kDefaultPort);

        auto explicitTrueDoc = JsonDoc::parse(R"({"directNetwork":{"enabled":true,"port":8444,"token":"B4M7N9"}})");
        auto explicitTrueWithTS = parseDirectConfig(explicitTrueDoc.root(), true);
        CHECK(explicitTrueWithTS.enabled);
        CHECK(explicitTrueWithTS.port == 8444);
        CHECK(explicitTrueWithTS.token == "B4M7N9");
    }

    // 5. LAN mDNS browser query builder, response parser, and Option-A peer merge
    {
        auto query = buildDirectMdnsPtrQuery();
        CHECK(query.size() > 16);
        CHECK(query[2] == 0x00 && query[3] == 0x00); // query
        CHECK(query[4] == 0x00 && query[5] == 0x01); // QDCOUNT=1
        CHECK(query[query.size() - 4] == 0x00 && query[query.size() - 3] == 0x0C); // PTR
        CHECK(query[query.size() - 2] == 0x00 && query[query.size() - 1] == 0x01); // IN

        auto appendU16 = [](std::vector<uint8_t>& b, uint16_t v) {
            b.push_back(static_cast<uint8_t>(v >> 8));
            b.push_back(static_cast<uint8_t>(v & 0xFF));
        };
        auto appendU32 = [](std::vector<uint8_t>& b, uint32_t v) {
            b.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
            b.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
            b.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
            b.push_back(static_cast<uint8_t>(v & 0xFF));
        };
        auto appendName = [](std::vector<uint8_t>& b, const std::string& dotted) {
            size_t pos = 0;
            while (pos < dotted.size()) {
                size_t dot = dotted.find('.', pos);
                size_t end = (dot == std::string::npos) ? dotted.size() : dot;
                b.push_back(static_cast<uint8_t>(end - pos));
                b.insert(b.end(), dotted.begin() + pos, dotted.begin() + end);
                if (dot == std::string::npos) break;
                pos = dot + 1;
            }
            b.push_back(0);
        };
        auto buildSamplePacket = [&](uint32_t ttl, const std::vector<std::string>& txts,
                                     const std::string& instName, uint16_t srvPort,
                                     const std::string& srvHost, const uint8_t ip4[4]) {
            std::vector<uint8_t> pkt;
            appendU16(pkt, 0);
            appendU16(pkt, 0x8400); // authoritative response
            appendU16(pkt, 0);      // qd
            appendU16(pkt, 4);      // an: PTR + SRV + TXT + A
            appendU16(pkt, 0);      // ns
            appendU16(pkt, 0);      // ar

            // PTR
            appendName(pkt, "_tailremote._tcp.local");
            appendU16(pkt, 12); appendU16(pkt, 1); appendU32(pkt, ttl);
            std::vector<uint8_t> rdata;
            appendName(rdata, instName);
            appendU16(pkt, static_cast<uint16_t>(rdata.size()));
            pkt.insert(pkt.end(), rdata.begin(), rdata.end());

            // SRV
            appendName(pkt, instName);
            appendU16(pkt, 33); appendU16(pkt, 0x8001); appendU32(pkt, ttl);
            rdata.clear();
            appendU16(rdata, 0); appendU16(rdata, 0); appendU16(rdata, srvPort);
            appendName(rdata, srvHost);
            appendU16(pkt, static_cast<uint16_t>(rdata.size()));
            pkt.insert(pkt.end(), rdata.begin(), rdata.end());

            // TXT
            appendName(pkt, instName);
            appendU16(pkt, 16); appendU16(pkt, 0x8001); appendU32(pkt, ttl);
            rdata.clear();
            for (const auto& kv : txts) {
                rdata.push_back(static_cast<uint8_t>(kv.size()));
                rdata.insert(rdata.end(), kv.begin(), kv.end());
            }
            appendU16(pkt, static_cast<uint16_t>(rdata.size()));
            pkt.insert(pkt.end(), rdata.begin(), rdata.end());

            // A
            appendName(pkt, srvHost);
            appendU16(pkt, 1); appendU16(pkt, 0x8001); appendU32(pkt, ttl);
            appendU16(pkt, 4);
            pkt.insert(pkt.end(), ip4, ip4 + 4);
            return pkt;
        };

        const uint8_t ipBytes[4] = {192, 168, 1, 88};
        auto pkt = buildSamplePacket(
            120,
            {"name=Desk PC", "os=Windows", "id=dev-remote-1", "host=192.168.1.88", "port=7444", "scheme=http"},
            "Desk-PC._tailremote._tcp.local", 7444, "desk-pc.local", ipBytes);
        auto parsed = parseDirectMdnsResponse(pkt.data(), pkt.size());
        CHECK(parsed.size() == 1);
        CHECK(parsed[0].displayName == "Desk PC");
        CHECK(parsed[0].os == "Windows");
        CHECK(parsed[0].deviceId == "dev-remote-1");
        CHECK(parsed[0].host == "192.168.1.88");
        CHECK(parsed[0].port == 7444);
        CHECK(parsed[0].scheme == "http");
        CHECK(parsed[0].ttl == 120);

        // Tailscale-only packet (url= present, no host/port/scheme TXT) should not advertise LAN direct port
        auto tsOnlyPkt = buildSamplePacket(
            120,
            {"name=TS Box", "os=macOS", "id=dev-ts-only", "url=https://ts-box.tail.ts.net:7443"},
            "TS-Box._tailremote._tcp.local", 7443, "ts-box.local", ipBytes);
        auto tsOnlyParsed = parseDirectMdnsResponse(tsOnlyPkt.data(), tsOnlyPkt.size());
        CHECK(tsOnlyParsed.size() == 1);
        CHECK(tsOnlyParsed[0].port == 0);

        // Goodbye TTL=0 packet preserves ttl=0 for eviction
        auto byePkt = buildSamplePacket(
            0, {"name=Desk PC", "id=dev-remote-1", "host=192.168.1.88", "port=7444", "scheme=http"},
            "Desk-PC._tailremote._tcp.local", 7444, "desk-pc.local", ipBytes);
        auto byeParsed = parseDirectMdnsResponse(byePkt.data(), byePkt.size());
        CHECK(byeParsed.size() == 1 && byeParsed[0].ttl == 0);

        // Truncated packet returns empty cleanly
        CHECK(parseDirectMdnsResponse(pkt.data(), 10).empty());
        CHECK(parseDirectMdnsResponse(pkt.data(), 24).empty());

        // Self-filtering and Option-A dedup merge
        DiscoveredLanPeer selfCand = parsed[0];
        selfCand.deviceId = "self-dev";
        DiscoveredLanPeer selfIpCand;
        selfIpCand.host = "192.168.1.10";
        selfIpCand.port = 7444;
        selfIpCand.scheme = "http";
        DiscoveredLanPeer onlineDup = parsed[0];
        onlineDup.deviceId = "dev-online-ts";
        DiscoveredLanPeer offlineDup = parsed[0];
        offlineDup.deviceId = "dev-offline-ts";
        offlineDup.displayName = "Recovered Via LAN";
        offlineDup.host = "192.168.1.99";
        offlineDup.latencyMs = 4;
        DiscoveredLanPeer lanOnly = parsed[0];
        lanOnly.deviceId = "dev-lan-only";
        lanOnly.displayName = "Pure LAN Box";
        lanOnly.host = "192.168.1.77";
        lanOnly.latencyMs = 2;

        TailnetPeer tsOnline;
        tsOnline.id = "ts-1";
        tsOnline.deviceId = "DEV-ONLINE-TS";
        tsOnline.name = "Online TS Box";
        tsOnline.available = true;
        tsOnline.networkPath = "direct";

        TailnetPeer tsOffline;
        tsOffline.id = "ts-2";
        tsOffline.deviceId = "dev-offline-ts";
        tsOffline.name = "Offline TS Box";
        tsOffline.available = false;

        auto merged = mergeLanPeers(
            {tsOnline, tsOffline},
            {selfCand, selfIpCand, onlineDup, offlineDup, lanOnly, lanOnly},
            "self-dev", {"192.168.1.10"}, 7444);
        CHECK(merged.size() == 3);
        bool sawOnlineTs = false, sawRecoveredLan = false, sawPureLan = false;
        for (const auto& p : merged) {
            if (p.id == "ts-1") {
                sawOnlineTs = true;
                CHECK(p.networkPath == "direct");
            } else if (p.id == "lan:dev-offline-ts") {
                sawRecoveredLan = true;
                CHECK(p.available && p.networkPath == "lan" && p.url == "http://192.168.1.99:7444");
                CHECK(p.latencyMs && *p.latencyMs == 4);
            } else if (p.id == "lan:dev-lan-only") {
                sawPureLan = true;
                CHECK(p.available && p.networkPath == "lan" && p.url == "http://192.168.1.77:7444");
                CHECK(p.latencyMs && *p.latencyMs == 2);
            }
        }
        CHECK(sawOnlineTs && sawRecoveredLan && sawPureLan);
    }

    // 6. Compile-time auto-update URL defaults to empty (disabled) when unset
    {
        CHECK(std::wstring(updater::kManifestUrl) == L"" TAILREMOTE_UPDATE_URL);
        if (updater::kManifestUrl[0] == L'\0') {
            auto r = updater::checkForUpdates("en", false, "");
            CHECK(r.ok);
            CHECK(!r.updateAvailable);
        }
    }

    // CLI status action selection for Direct Network bind errors
    {
        auto actionsFor = [](const char* json) {
            auto doc = JsonDoc::parse(json);
            return cli::collectStatusActions(doc);
        };
        auto a1 = actionsFor(R"({"url":"","networkError":"Tailscale is not connected","displays":[{"id":"d1"}],"direct":{"enabled":false,"port":7444,"error":"Could not bind Direct Network port 7444"}})");
        CHECK(a1.size() == 1 && a1[0] == "Could not bind Direct Network port 7444");

        auto a2 = actionsFor(R"({"url":"https://pc.ts.net:7443","networkError":"","displays":[{"id":"d1"}],"direct":{"enabled":false,"port":7444,"error":"Could not bind Direct Network port 7444"}})");
        CHECK(a2.empty());

        auto a3 = actionsFor(R"({"url":"","networkError":"Tailscale is not connected","displays":[{"id":"d1"}],"direct":{"enabled":false,"port":7444}})");
        CHECK(a3.size() == 1 && a3[0] == "Tailscale is not connected");

        auto a4 = actionsFor(R"({"url":"","networkError":"","displays":[{"id":"d1"}],"direct":{"enabled":false}})");
        CHECK(a4.size() == 1 && a4[0] == "Connect Tailscale and enable HTTPS on your tailnet.");

        auto a5 = actionsFor(R"({"url":"","networkError":"Tailscale is not installed","displays":[{"id":"d1"}],"direct":{"enabled":true,"port":8444}})");
        CHECK(a5.empty());

        auto a6 = actionsFor(R"({"url":"","networkError":"Tailscale is not connected","displays":[{"id":"d1"}],"direct":{"enabled":true,"port":7444,"error":"Could not bind Direct Network port 7444"}})");
        CHECK(a6.size() == 1 && a6[0] == "Could not bind Direct Network port 7444");

        auto a7 = actionsFor(R"({"url":"","networkError":"Tailscale is not connected","displays":[],"direct":{"enabled":false,"port":7444,"error":"Could not bind Direct Network port 7444"}})");
        CHECK(a7.size() == 2 && a7[0] == "Could not bind Direct Network port 7444");
    }

    std::puts("test_direct_network: ALL PASSED");
    return 0;
}
