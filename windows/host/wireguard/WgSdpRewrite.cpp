#include "WgSdpRewrite.h"
#include <charconv>
#include <sstream>
#include <string_view>
#include <vector>

namespace tv::wg {
namespace {

std::vector<std::string_view> splitSpaces(std::string_view line) {
    std::vector<std::string_view> parts;
    size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
        if (i >= line.size()) break;
        size_t start = i;
        while (i < line.size() && line[i] != ' ' && line[i] != '\t') ++i;
        parts.push_back(line.substr(start, i - start));
    }
    return parts;
}

bool parsePort(std::string_view s, uint16_t& out) {
    int v = 0;
    auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || end != s.data() + s.size() || v <= 0 || v > 65535) return false;
    out = static_cast<uint16_t>(v);
    return true;
}

bool isIPv4Literal(std::string_view s) {
    int parts = 0;
    size_t i = 0;
    while (i < s.size()) {
        if (s[i] < '0' || s[i] > '9') return false;
        int val = 0;
        int digits = 0;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9') {
            val = val * 10 + (s[i] - '0');
            if (val > 255 || ++digits > 3) return false;
            ++i;
        }
        ++parts;
        if (i == s.size()) break;
        if (s[i] != '.') return false;
        ++i;
    }
    return parts == 4;
}

std::vector<std::string> splitLines(const std::string& sdp, bool& hasCrlf) {
    hasCrlf = (sdp.find("\r\n") != std::string::npos);
    std::vector<std::string> lines;
    size_t pos = 0;
    while (pos <= sdp.size()) {
        size_t nl = sdp.find('\n', pos);
        std::string line = (nl == std::string::npos) ? sdp.substr(pos) : sdp.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(std::move(line));
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }
    return lines;
}

} // namespace

bool extractRemoteCandidate(const std::string& sdp,
                            std::string& remoteIpOut,
                            uint16_t& remotePortOut) {
    remoteIpOut.clear();
    remotePortOut = 0;
    bool hasCrlf = true;
    auto lines = splitLines(sdp, hasCrlf);
    for (const auto& line : lines) {
        if (line.rfind("a=candidate:", 0) != 0) continue;
        // Format: a=candidate:<foundation> <component> <proto> <priority> <ip> <port> typ <type> ...
        auto parts = splitSpaces(std::string_view(line).substr(12));
        if (parts.size() < 8) continue;
        if (parts[2] != "udp" && parts[2] != "UDP") continue;
        if (!isIPv4Literal(parts[4])) continue;
        uint16_t port = 0;
        if (!parsePort(parts[5], port)) continue;
        if (parts[6] != "typ") continue;
        remoteIpOut = std::string(parts[4]);
        remotePortOut = port;
        return true;
    }
    return false;
}

bool rewriteAnswerSdpForGateway(const std::string& sdp,
                                std::string& remoteIpOut,
                                uint16_t& remotePortOut,
                                const std::string& localIp,
                                uint16_t localPort,
                                std::string& rewrittenOut) {
    if (!extractRemoteCandidate(sdp, remoteIpOut, remotePortOut)) {
        return false;
    }
    bool hasCrlf = true;
    auto lines = splitLines(sdp, hasCrlf);
    const std::string eol = hasCrlf ? "\r\n" : "\n";
    const std::string remotePortStr = std::to_string(remotePortOut);
    const std::string localPortStr = std::to_string(localPort);

    rewrittenOut.clear();
    rewrittenOut.reserve(sdp.size() + 64);
    for (size_t idx = 0; idx < lines.size(); ++idx) {
        std::string line = lines[idx];
        if (line.rfind("a=candidate:", 0) == 0) {
            auto parts = splitSpaces(std::string_view(line).substr(12));
            if (parts.size() >= 8 && (parts[2] == "udp" || parts[2] == "UDP") &&
                parts[4] == remoteIpOut && parts[5] == remotePortStr) {
                std::string rebuilt = "a=candidate:";
                for (size_t i = 0; i < parts.size(); ++i) {
                    if (i > 0) rebuilt.push_back(' ');
                    if (i == 4) rebuilt += localIp;
                    else if (i == 5) rebuilt += localPortStr;
                    else rebuilt.append(parts[i]);
                }
                line = std::move(rebuilt);
            }
        } else if (line == "c=IN IP4 " + remoteIpOut) {
            line = "c=IN IP4 " + localIp;
        } else if (line.rfind("m=video ", 0) == 0 ||
                   line.rfind("m=audio ", 0) == 0 ||
                   line.rfind("m=application ", 0) == 0) {
            auto parts = splitSpaces(line);
            if (parts.size() >= 2 && parts[1] == remotePortStr) {
                std::string rebuilt;
                for (size_t i = 0; i < parts.size(); ++i) {
                    if (i > 0) rebuilt.push_back(' ');
                    rebuilt.append(i == 1 ? std::string_view(localPortStr) : parts[i]);
                }
                line = std::move(rebuilt);
            }
        }
        rewrittenOut += line;
        if (idx + 1 < lines.size()) rewrittenOut += eol;
    }
    return true;
}

} // namespace tv::wg
