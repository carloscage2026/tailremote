#include "Cli.h"
#include "CliInternal.h"
#include "DirectNetwork.h"
#include "wireguard/WgConfig.h"
#include "HttpClient.h"
#include "I18n.h"
#include "SettingsStore.h"
#include "Tailnet.h"
#include "WakeOnLAN.h"
#include <windows.h>
#include <shellapi.h>
#include <winhttp.h>
#include <algorithm>
#include <charconv>
#include <cstdio>

namespace tv {
namespace {
using cli::fail;
using cli::fetchStatus;

std::string utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), nullptr, 0, nullptr, nullptr);
    std::string out(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), out.data(), n, nullptr, nullptr);
    return out;
}

void attachParentConsoleIfNeeded() {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE err = GetStdHandle(STD_ERROR_HANDLE);
    auto isRedirected = [](HANDLE h) {
        if (!h || h == INVALID_HANDLE_VALUE) return false;
        DWORD t = GetFileType(h);
        return t == FILE_TYPE_PIPE || t == FILE_TYPE_DISK;
    };
    const bool outRedir = isRedirected(out);
    const bool errRedir = isRedirected(err);
    if (outRedir && errRedir) return;
    if (AttachConsole(ATTACH_PARENT_PROCESS)) {
        FILE* f = nullptr;
        if (!outRedir) freopen_s(&f, "CONOUT$", "w", stdout);
        if (!errRedir) freopen_s(&f, "CONOUT$", "w", stderr);
    }
}

struct HttpResult {
    DWORD status = 0;
    DWORD winHttpError = 0;
    std::string body;
};

bool isHostNotRunningError(DWORD err) {
    return err == ERROR_WINHTTP_CANNOT_CONNECT;
}

HttpResult localApi(const wchar_t* method, const wchar_t* path, const std::string& body = {}, int receiveTimeoutMs = 3000) {
    std::wstring headers = body.empty()
        ? L"Origin: http://127.0.0.1:17581\r\n"
        : L"Origin: http://127.0.0.1:17581\r\nContent-Type: application/json\r\n";
    if (const std::string localKey = settings::readLocalKey(); !localKey.empty()) {
        headers += settings::kLocalKeyHeaderW;
        headers += L": ";
        headers += i18n::toWide(localKey);
        headers += L"\r\n";
    }
    tv::http::RequestOptions opts;
    opts.method = method;
    opts.path = path;
    opts.headers = headers.c_str();
    opts.body = body;
    opts.maxBytes = 1024 * 1024;
    auto resp = tv::http::requestDirect(L"127.0.0.1", 17581, opts, 1500, 1500, 2000, receiveTimeoutMs);
    HttpResult res;
    res.status = resp.status;
    res.winHttpError = resp.winHttpError;
    res.body = std::move(resp.body);
    return res;
}

void printHelp() {
    std::fputs(
        "TailRemote - Remote desktop over Tailscale\n"
        "\n"
        "Usage:\n"
        "  tailremote                         Open the TailRemote desktop window\n"
        "  tailremote start [--headless]      Launch host in background and wait until ready\n"
        "  tailremote stop                    Stop the running TailRemote host\n"
        "  tailremote status                  Show host status, URL, displays, and online peers\n"
        "  tailremote url                     Print this device's HTTPS remote desktop URL\n"
        "  tailremote update                  Check for updates and install if available\n"
        "  tailremote direct on [--port N]    Enable Direct Network (LAN / VPN) listener\n"
        "  tailremote direct off              Disable Direct Network listener\n"
        "  tailremote direct rotate-token     Generate a new Direct Network passcode\n"
        "  tailremote direct trusted          List trusted devices\n"
        "  tailremote direct revoke ID        Revoke a trusted device\n"
        "  tailremote wg <subcommand>         Manage built-in app-only WireGuard mesh\n"
        "                                     (init | on | off | status | import <file> |\n"
        "                                      export [--private | --peer-snippet] |\n"
        "                                      peer add | peer remove | peers)\n"
        "  tailremote display add [--width W] [--height H] [--hidpi]\n"
        "                                     Create or resize the virtual display\n"
        "  tailremote display remove          Remove the virtual display\n"
        "  tailremote wake <peer|mac>         Send Wake-on-LAN packet to an offline peer or MAC\n"
        "  tailremote --help                  Show this help message\n"
        "\n"
        "Troubleshooting & agent guide: https://tailremote.com/SKILL.md\n",
        stdout);
    std::fflush(stdout);
}

int runUrl() {
    auto status = fetchStatus();
    if (!status) {
        return fail("TailRemote is not running. Run `tailremote start` first.");
    }
    auto url = status->root().str("url");
    if (url.empty()) {
        auto reason = status->root().str("networkError");
        return fail(reason.empty() ? "Tailscale HTTPS URL is not ready yet." : reason);
    }
    std::fprintf(stdout, "%s\n", url.c_str());
    std::fflush(stdout);
    return 0;
}

int runUpdate() {
    auto checkRes = localApi(L"POST", L"/api/update/check", R"({"manual":true})", 15000);
    if (checkRes.status == 0) {
        if (isHostNotRunningError(checkRes.winHttpError)) {
            return fail("TailRemote is not running. Run `tailremote start` first.");
        }
        return fail(checkRes.winHttpError == ERROR_WINHTTP_TIMEOUT
                        ? "Timed out waiting for TailRemote host to check for updates."
                        : ("Could not communicate with TailRemote host (WinHTTP error " +
                           std::to_string(checkRes.winHttpError) + ")."));
    }
    auto checkDoc = JsonDoc::parse(checkRes.body);
    if (checkRes.status != 200 || !checkDoc.isObject()) {
        std::string err = checkDoc.isObject() ? checkDoc.root().str("error") : "";
        return fail(err.empty() ? "Could not check for updates." : err);
    }
    auto root = checkDoc.root();
    if (!root.boolean("ok", true)) {
        std::string err = root.str("error");
        return fail(err.empty() ? "Could not check for updates." : err);
    }
    auto updateObj = root["update"];
    std::string current = root.str("currentVersion");
    if (current.empty()) current = updateObj.str("current");
    const bool updateAvailable = root.boolean("updateAvailable", false);
    std::string latest = updateObj.str("available");
    if (!updateAvailable || latest.empty() || latest == current) {
        if (current.empty()) {
            std::fputs("Up to date.\n", stdout);
        } else {
            std::fprintf(stdout, "Up to date (%s).\n", current.c_str());
        }
        std::fflush(stdout);
        return 0;
    }

    auto installRes = localApi(L"POST", L"/api/update/install", {}, 15000);
    if (installRes.status == 0) {
        if (isHostNotRunningError(installRes.winHttpError)) {
            return fail("TailRemote is not running. Run `tailremote start` first.");
        }
        return fail(installRes.winHttpError == ERROR_WINHTTP_TIMEOUT
                        ? "Timed out waiting for TailRemote host to start update."
                        : ("Could not communicate with TailRemote host (WinHTTP error " +
                           std::to_string(installRes.winHttpError) + ")."));
    }
    auto installDoc = JsonDoc::parse(installRes.body);
    if (installRes.status != 200) {
        std::string err = installDoc.isObject() ? installDoc.root().str("error") : "";
        return fail(err.empty() ? "Could not start update." : err);
    }
    std::fprintf(stdout, "Updating %s -> %s...\n", current.c_str(), latest.c_str());
    std::fflush(stdout);
    return 0;
}

std::optional<int> parseIntStrict(std::string_view s) {
    if (s.empty()) return std::nullopt;
    int v = 0;
    auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || end != s.data() + s.size()) return std::nullopt;
    return v;
}

std::optional<int> intFlag(const std::string& name, const std::vector<std::string>& args) {
    for (size_t i = 0; i + 1 < args.size(); ++i) {
        if (args[i] == name) {
            return parseIntStrict(args[i + 1]);
        }
    }
    return std::nullopt;
}

int runDirect(const std::vector<std::string>& args) {
    if (args.size() < 3) {
        return fail("Usage: tailremote direct on [--port N] | off | rotate-token | trusted | revoke ID");
    }
    const std::string& action = args[2];
    auto payloadDoc = MutJsonDoc::object();
    std::optional<bool> setEnabled;
    std::optional<int> setPort;
    bool rotateToken = false;
    if (action == "trusted" || action == "revoke") {
        bool remove = action == "revoke";
        if (remove && (args.size() != 4 || !settings::isValidLocalKey(args[3])))
            return fail("Usage: tailremote direct revoke ID");
        std::wstring path = L"/api/direct/credentials";
        if (remove) path += L"/" + i18n::toWide(args[3]);
        auto result = localApi(remove ? L"DELETE" : L"GET", path.c_str());
        if (result.status != 200) return fail("Could not access trusted device.");
        if (!remove) std::puts(result.body.c_str());
        return 0;
    }
    if (action == "on") {
        setEnabled = true;
        payloadDoc.root().set("enabled", true);
        if (auto port = intFlag("--port", args)) {
            setPort = *port;
            payloadDoc.root().set("port", *port);
        }
    } else if (action == "off") {
        setEnabled = false;
        payloadDoc.root().set("enabled", false);
    } else if (action == "rotate-token") {
        rotateToken = true;
        payloadDoc.root().set("rotateToken", true);
    } else {
        return fail("Unknown direct subcommand: " + action);
    }

    auto res = localApi(L"POST", L"/api/direct", payloadDoc.dump(), 10000);
    if (res.status == 0) {
        if (!isHostNotRunningError(res.winHttpError)) {
            return fail(res.winHttpError == ERROR_WINHTTP_TIMEOUT
                            ? "Timed out waiting for TailRemote host to update Direct Network settings."
                            : ("Could not communicate with TailRemote host (WinHTTP error " +
                               std::to_string(res.winHttpError) + ")."));
        }
        DirectConfig cfg = loadDirectConfig();
        if (setEnabled) cfg.enabled = *setEnabled;
        if (setPort) {
            if (!isValidDirectPort(*setPort))
                return fail("Direct port must be between 1024 and 65535 (excluding 7443 and 17581).");
            cfg.port = static_cast<uint16_t>(*setPort);
        }
        if (rotateToken || (cfg.enabled && cfg.token.empty())) {
            std::string tokErr;
            cfg.token = generateDirectToken(&tokErr);
            if (cfg.token.empty()) return fail(tokErr.empty() ? "Failed to generate random token" : tokErr);
        }
        std::string saveErr;
        if (!saveDirectConfig(cfg, &saveErr)) {
            return fail(saveErr.empty() ? "Could not save Direct Network settings." : saveErr);
        }
        std::fprintf(stdout, "Direct:   %s (port %d; starts on next `tailremote start`)\n",
                     cfg.enabled ? "enabled" : "disabled", cfg.port);
        if (cfg.enabled && !cfg.token.empty()) {
            auto ifaces = listDirectInterfaces();
            if (!ifaces.empty()) {
                std::fputs("URLs:\n", stdout);
                for (const auto& iface : ifaces) {
                    auto u = directShareURL(iface.address, cfg.port, cfg.token);
                    std::fprintf(stdout, "  - %s\n", u.c_str());
                }
            }
        }
        std::fflush(stdout);
        return 0;
    }

    auto parsed = JsonDoc::parse(res.body);
    if (res.status != 200 || !parsed.isObject()) {
        std::string err = parsed.isObject() ? parsed.root().str("error") : "";
        return fail(err.empty() ? "Could not update Direct Network settings." : err);
    }
    bool enabled = parsed.root().boolean("enabled", false);
    int port = parsed.root().i32("port", int(DirectConfig::kDefaultPort));
    std::fprintf(stdout, "Direct:   %s (port %d)\n", enabled ? "enabled" : "disabled", port);
    if (enabled && parsed["urls"].isArray() && parsed["urls"].size() > 0) {
        std::fputs("URLs:\n", stdout);
        parsed["urls"].forEachArray([](JsonVal u) {
            if (u.isString()) std::fprintf(stdout, "  - %s\n", u.str().c_str());
        });
    }
    std::fflush(stdout);
    return 0;
}

int runDisplay(const std::vector<std::string>& args) {
    if (args.size() < 3) {
        return fail("Usage: tailremote display <add|remove> [--width W] [--height H] [--hidpi]");
    }
    const auto& action = args[2];
    if (action == "remove") {
        auto res = localApi(L"DELETE", L"/api/displays/virtual", {}, 15000);
        if (res.status == 0) {
            return fail("TailRemote is not running. Run `tailremote start` first.");
        }
        auto parsed = JsonDoc::parse(res.body);
        if (res.status != 200) {
            std::string err = parsed.isObject() ? parsed.root().str("error") : "";
            return fail(err.empty() ? "Could not remove virtual display." : err);
        }
        std::fputs("Display:  removed\n", stdout);
        std::fflush(stdout);
        return 0;
    }
    if (action != "add") {
        return fail("Unknown display action `" + action + "`. Expected `add` or `remove`.");
    }

    int width = 1920, height = 1080;
    bool hiDPI = false;
    for (size_t i = 3; i < args.size(); ++i) {
        if (args[i] == "--hidpi") { hiDPI = true; continue; }
        if ((args[i] == "--width" || args[i] == "--height") && i + 1 < args.size()) {
            const bool isW = (args[i] == "--width");
            int val = parseIntStrict(args[++i]).value_or(0);
            if (val < 640 || val > 32768) {
                return fail("Invalid display dimension. Expected an integer between 640 and 32768.");
            }
            if (isW) width = val; else height = val;
        } else {
            return fail("Unknown option `" + args[i] + "`.");
        }
    }

    auto payloadDoc = MutJsonDoc::object();
    payloadDoc.root().set("width", width).set("height", height).set("hiDPI", hiDPI);
    auto res = localApi(L"POST", L"/api/displays", payloadDoc.dump(), 15000);
    if (res.status == 0) {
        return fail("TailRemote is not running. Run `tailremote start` first.");
    }
    auto parsed = JsonDoc::parse(res.body);
    if (res.status != 200 || !parsed.isObject()) {
        std::string err = parsed.isObject() ? parsed.root().str("error") : "";
        return fail(err.empty() ? "Could not create virtual display." : err);
    }
    std::fprintf(stdout, "Display:  %dx%d (%dx%d px)\n",
                 parsed.root().i32("width", width), parsed.root().i32("height", height),
                 parsed.root().i32("pixelWidth", width), parsed.root().i32("pixelHeight", height));
    std::fflush(stdout);
    return 0;
}

int runWake(const std::vector<std::string>& args) {
    std::string target;
    std::string broadcastOverride;
    for (size_t i = 2; i < args.size(); ++i) {
        const auto& arg = args[i];
        if (arg == "--broadcast") {
            if (i + 1 >= args.size()) return fail("Missing IPv4 address after --broadcast.");
            broadcastOverride = args[++i];
        } else if (arg == "--help" || arg == "-h") {
            std::fputs("Usage: tailremote wake <peer|mac> [--broadcast <ip>]\n", stdout);
            std::fflush(stdout);
            return 0;
        } else if (!arg.empty() && arg[0] == '-') {
            return fail("Unknown flag: " + arg);
        } else if (target.empty()) {
            target = arg;
        } else {
            return fail("Unexpected argument: " + arg);
        }
    }
    if (target.empty()) {
        return fail("Usage: tailremote wake <peer|mac> [--broadcast <ip>]");
    }
    if (!broadcastOverride.empty() && !wol::isValidBroadcastIPv4(broadcastOverride)) {
        return fail("Invalid broadcast IPv4 address: " + broadcastOverride);
    }

    auto cached = wol::findCachedPeer(target);
    auto targetInterfaces = wol::resolveInterfaces(target, cached ? &*cached : nullptr);
    auto rawMac = wol::normalizeMac(target);
    if (targetInterfaces.empty()) {
        if (rawMac) {
            std::string err;
            if (!wol::sendMagicPacket(*rawMac, broadcastOverride, &err)) {
                return fail(err.empty() ? "Could not send Wake-on-LAN packet." : err);
            }
            std::fprintf(stdout, "Wake packet sent via %s (%s).\n", deviceName().c_str(), rawMac->c_str());
            std::fflush(stdout);
            return 0;
        }
        return fail("No cached MAC address found for '" + target +
                    "'. Run `tailremote status` while the peer is online first, or pass a MAC address (XX:XX:XX:XX:XX:XX).");
    }

    std::vector<TailnetPeer> onlinePeers;
    const auto localLans = wol::activeLanInterfaces();
    bool hasLocalMatch = false;
    for (const auto& iface : targetInterfaces) {
        if (wol::matchesSubnet(localLans, iface.subnet, iface.ip)) {
            hasLocalMatch = true;
            break;
        }
    }
    if (!hasLocalMatch) {
        auto ts = readTailnet();
        if (ts.ok()) {
            onlinePeers = availableDesktops(ts.net.peers);
        }
    }

    auto wr = wol::wakeInterfaces(targetInterfaces, broadcastOverride, onlinePeers, deviceName(), &localLans);
    if (!wr.ok) {
        return fail(wr.error.empty() ? "Could not send Wake-on-LAN packet." : wr.error);
    }
    std::fprintf(stdout, "Wake packet sent via %s (%s).\n", wr.via.c_str(), wr.mac.c_str());
    std::fflush(stdout);
    return 0;
}

} // namespace

namespace cli {
int fail(const std::string& msg) {
    std::fprintf(stderr, "Error: %s\n", msg.c_str());
    std::fflush(stderr);
    return 1;
}

std::optional<JsonDoc> fetchStatus() {
    auto res = localApi(L"GET", L"/api/status");
    if (res.status != 200) return std::nullopt;
    auto parsed = JsonDoc::parse(res.body);
    if (!parsed.isObject()) return std::nullopt;
    return parsed;
}
} // namespace cli

std::vector<std::string> commandLineArgs() {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::vector<std::string> out;
    if (argv) {
        out.reserve(argc);
        for (int i = 0; i < argc; ++i) out.push_back(utf8(argv[i]));
        LocalFree(argv);
    }
    return out;
}

bool isCliCommand(const std::vector<std::string>& args) {
    if (args.size() < 2) return false;
    const auto& cmd = args[1];
    return cmd == "start" || cmd == "stop" || cmd == "url" || cmd == "status" ||
           cmd == "update" || cmd == "direct" || cmd == "wg" || cmd == "display" ||
           cmd == "wake" || cmd == "help" || cmd == "--help" || cmd == "-h";
}

namespace {
std::optional<std::string> strFlag(const std::string& name, const std::vector<std::string>& args) {
    for (size_t i = 0; i + 1 < args.size(); ++i) {
        if (args[i] == name) return args[i + 1];
    }
    return std::nullopt;
}
bool hasFlag(const std::string& name, const std::vector<std::string>& args) {
    for (const auto& a : args) {
        if (a == name) return true;
    }
    return false;
}
bool readTextFileUtf8(const std::string& path, std::string& out) {
    std::wstring wpath = i18n::toWide(path);
    HANDLE f = CreateFileW(wpath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(f, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 256 * 1024) {
        CloseHandle(f);
        return false;
    }
    out.resize(static_cast<size_t>(sz.QuadPart));
    DWORD got = 0;
    bool ok = ReadFile(f, out.data(), static_cast<DWORD>(out.size()), &got, nullptr) && got == out.size();
    CloseHandle(f);
    if (!ok) out.clear();
    return ok;
}
int printWgStatusJson(JsonVal wg) {
    const bool enabled = wg.boolean("enabled", false);
    const bool listening = wg.boolean("listening", false);
    std::fprintf(stdout, "WireGuard: %s%s\n",
                 enabled ? "enabled" : "disabled",
                 enabled ? (listening ? " (listening)" : " (stopped)") : "");
    if (!wg.str("address").empty()) std::fprintf(stdout, "Address:   %s\n", wg.str("address").c_str());
    std::fprintf(stdout, "Port:      %d (HTTP %d)\n", wg.i32("listenPort", 51820), wg.i32("httpPort", 7444));
    if (!wg.str("publicKey").empty()) std::fprintf(stdout, "PublicKey: %s\n", wg.str("publicKey").c_str());
    if (!wg.str("error").empty()) std::fprintf(stdout, "Error:     %s\n", wg.str("error").c_str());
    auto peers = wg["peers"];
    if (peers.isArray() && peers.size() > 0) {
        std::fputs("Peers:\n", stdout);
        peers.forEachArray([](JsonVal p) {
            std::string label = p.str("name").empty() ? p.str("publicKey").substr(0, 12) : p.str("name");
            std::fprintf(stdout, "  - %s (%s", label.c_str(), p.boolean("connected", false) ? "connected" : "idle");
            if (!p.str("endpoint").empty()) std::fprintf(stdout, ", %s", p.str("endpoint").c_str());
            if (!p.str("gatewayUrl").empty()) std::fprintf(stdout, ", %s", p.str("gatewayUrl").c_str());
            std::fputs(")\n", stdout);
        });
    }
    std::fflush(stdout);
    return 0;
}
int runWireGuard(const std::vector<std::string>& args) {
    if (args.size() < 3) {
        return fail("Usage: tailremote wg init [--address CIDR] [--port N] | on | off | status | import <file> | export [--private | --peer-snippet --endpoint HOST:PORT] | peer add --pubkey KEY --allowed CIDR [--endpoint HOST:PORT] [--psk KEY] [--name NAME] | peer remove <pubkey|name> | peers");
    }
    const std::string& sub = args[2];

    if (sub == "status") {
        auto res = localApi(L"GET", L"/api/wireguard", {}, 5000);
        if (res.status == 200) {
            auto doc = JsonDoc::parse(res.body);
            if (doc.isObject()) return printWgStatusJson(doc.root());
        }
        wg::WgConfig cfg = wg::loadWgConfig();
        std::fprintf(stdout, "WireGuard: %s (host not running)\n", cfg.enabled ? "enabled" : "disabled");
        std::fprintf(stdout, "Address:   %s\nPort:      %d\n", cfg.address.c_str(), int(cfg.listenPort));
        if (!cfg.publicKey.empty()) std::fprintf(stdout, "PublicKey: %s\n", cfg.publicKey.c_str());
        std::fprintf(stdout, "Peers:     %zu\n", cfg.peers.size());
        std::fflush(stdout);
        return 0;
    }

    if (sub == "peers") {
        auto res = localApi(L"GET", L"/api/peers?refresh=1", {}, 10000);
        if (res.status != 200) {
            return fail("TailRemote is not running. Run `tailremote start` first.");
        }
        auto doc = JsonDoc::parse(res.body);
        size_t count = 0;
        if (doc.isArray()) {
            doc.root().forEachArray([&](JsonVal p) {
                if (p.str("networkPath") != "wireguard") return;
                ++count;
                std::fprintf(stdout, "%s (%s, %dms): %s\n",
                             p.str("name").c_str(),
                             p.str("dns").c_str(),
                             p.i32("latencyMs", 0),
                             p.str("url").c_str());
            });
        }
        if (count == 0) std::fputs("No reachable WireGuard peers.\n", stdout);
        std::fflush(stdout);
        return 0;
    }

    if (sub == "export") {
        const bool includePriv = hasFlag("--private", args);
        const bool peerSnippet = hasFlag("--peer-snippet", args);
        wg::WgConfig cfg = wg::loadWgConfig();
        if (auto res = localApi(L"GET", includePriv ? L"/api/wireguard/export?includePrivate=1" : L"/api/wireguard/export", {}, 5000);
            res.status == 200 && !peerSnippet) {
            std::fputs(res.body.c_str(), stdout);
            std::fflush(stdout);
            return 0;
        }
        wg::ensureWgKeys(cfg);
        if (peerSnippet) {
            std::string ep = strFlag("--endpoint", args).value_or("");
            std::string name = strFlag("--name", args).value_or(deviceName());
            std::string snip = wg::formatPeerSnippet(cfg, ep, name);
            std::fputs(snip.c_str(), stdout);
            std::fflush(stdout);
            return 0;
        }
        std::string conf = wg::exportWgConfText(cfg, includePriv);
        if (conf.empty()) return fail("Could not export WireGuard configuration.");
        std::fputs(conf.c_str(), stdout);
        std::fflush(stdout);
        return 0;
    }

    auto payload = MutJsonDoc::object();
    bool needOfflineSave = false;
    wg::WgConfig offlineCfg = wg::loadWgConfig();

    if (sub == "init") {
        payload.root().set("generateKeys", true);
        if (auto addr = strFlag("--address", args)) {
            payload.root().set("address", *addr);
            offlineCfg.address = *addr;
        }
        if (auto port = intFlag("--port", args)) {
            payload.root().set("listenPort", *port);
            offlineCfg.listenPort = static_cast<uint16_t>(*port);
        }
        if (hasFlag("--enable", args)) {
            payload.root().set("enabled", true);
            offlineCfg.enabled = true;
        }
        offlineCfg.privateKey.clear();
        offlineCfg.publicKey.clear();
        std::string err;
        if (!wg::ensureWgKeys(offlineCfg, &err)) return fail(err);
        needOfflineSave = true;
    } else if (sub == "on") {
        payload.root().set("enabled", true);
        offlineCfg.enabled = true;
        if (auto addr = strFlag("--address", args)) {
            payload.root().set("address", *addr);
            offlineCfg.address = *addr;
        }
        if (auto port = intFlag("--port", args)) {
            payload.root().set("listenPort", *port);
            offlineCfg.listenPort = static_cast<uint16_t>(*port);
        }
        wg::ensureWgKeys(offlineCfg);
        needOfflineSave = true;
    } else if (sub == "off") {
        payload.root().set("enabled", false);
        offlineCfg.enabled = false;
        needOfflineSave = true;
    } else if (sub == "import") {
        if (args.size() < 4) return fail("Usage: tailremote wg import <path-to-conf>");
        std::string text;
        if (!readTextFileUtf8(args[3], text)) return fail("Could not read file: " + args[3]);
        payload.root().set("importConf", text);
        std::string err;
        if (!wg::importWgConfText(text, offlineCfg, &err)) return fail(err);
        needOfflineSave = true;
    } else if (sub == "peer" && args.size() >= 4) {
        const std::string& action = args[3];
        if (action == "add") {
            auto pub = strFlag("--pubkey", args);
            auto allowed = strFlag("--allowed", args);
            if (!pub || !allowed) return fail("Usage: tailremote wg peer add --pubkey KEY --allowed CIDR [--endpoint HOST:PORT] [--psk KEY] [--name NAME]");
            auto pObj = payload.root().addObj("addPeer");
            pObj.set("publicKey", *pub);
            auto aips = pObj.addArr("allowedIps");
            aips.push(*allowed);
            wg::WgPeerConfig pc;
            pc.publicKey = *pub;
            pc.allowedIps.push_back(*allowed);
            if (auto ep = strFlag("--endpoint", args)) { pObj.set("endpoint", *ep); pc.endpoint = *ep; }
            if (auto psk = strFlag("--psk", args)) { pObj.set("presharedKey", *psk); pc.presharedKey = *psk; }
            if (auto nm = strFlag("--name", args)) { pObj.set("name", *nm); pc.name = *nm; }
            if (auto ka = intFlag("--keepalive", args)) {
                pObj.set("persistentKeepalive", *ka);
                pc.persistentKeepalive = static_cast<uint16_t>(std::clamp(*ka, 0, 65535));
            }
            bool replaced = false;
            for (auto& existing : offlineCfg.peers) {
                if (existing.publicKey == pc.publicKey) { existing = pc; replaced = true; break; }
            }
            if (!replaced) offlineCfg.peers.push_back(std::move(pc));
            needOfflineSave = true;
        } else if (action == "remove" && args.size() >= 5) {
            payload.root().set("removePeer", args[4]);
            std::erase_if(offlineCfg.peers, [&](const auto& p) {
                return p.publicKey == args[4] || (!p.name.empty() && p.name == args[4]);
            });
            needOfflineSave = true;
        } else {
            return fail("Unknown wg peer subcommand.");
        }
    } else {
        return fail("Unknown wg subcommand: " + sub);
    }

    auto res = localApi(L"POST", L"/api/wireguard", payload.dump(), 10000);
    if (res.status == 0 && isHostNotRunningError(res.winHttpError) && needOfflineSave) {
        std::string saveErr;
        if (!wg::saveWgConfig(offlineCfg, &saveErr)) return fail(saveErr.empty() ? "Could not save WireGuard config." : saveErr);
        std::fprintf(stdout, "WireGuard: %s (saved; starts on next `tailremote start`)\n", offlineCfg.enabled ? "enabled" : "disabled");
        std::fprintf(stdout, "Address:   %s\nPublicKey: %s\n", offlineCfg.address.c_str(), offlineCfg.publicKey.c_str());
        std::fflush(stdout);
        return 0;
    }
    auto doc = JsonDoc::parse(res.body);
    if (res.status != 200 || !doc.isObject()) {
        std::string err = doc.isObject() ? doc.root().str("error") : "";
        return fail(err.empty() ? "Could not update WireGuard settings." : err);
    }
    return printWgStatusJson(doc.root());
}
} // namespace

int runCli(const std::vector<std::string>& args, bool attachConsole) {
    if (attachConsole) attachParentConsoleIfNeeded();
    SetConsoleOutputCP(CP_UTF8);
    if (args.size() < 2) {
        printHelp();
        return 0;
    }
    const auto& cmd = args[1];
    if (cmd == "help" || cmd == "--help" || cmd == "-h") {
        printHelp();
        return 0;
    }
    if (cmd == "start") return cli::runStart();
    if (cmd == "stop") return cli::runStop();
    if (cmd == "url") return runUrl();
    if (cmd == "status") return cli::runStatus();
    if (cmd == "update") return runUpdate();
    if (cmd == "direct") return runDirect(args);
    if (cmd == "wg") return runWireGuard(args);
    if (cmd == "display") return runDisplay(args);
    if (cmd == "wake") return runWake(args);
    printHelp();
    return 2;
}
} // namespace tv
