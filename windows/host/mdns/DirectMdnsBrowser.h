#pragma once

#include "Tailnet.h"
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace tv {

struct DiscoveredLanPeer {
    std::string instanceName;
    std::string displayName;
    std::string os;
    std::string deviceId;
    std::string host;
    uint16_t port = 0;
    std::string scheme = "http";
    std::string tailscaleUrl;
    uint32_t ttl = 120;
    std::optional<int> latencyMs;
};

std::vector<uint8_t> buildDirectMdnsPtrQuery(
    const std::string& serviceType = "_tailremote._tcp.local");

std::vector<DiscoveredLanPeer> parseDirectMdnsResponse(
    const uint8_t* pkt,
    size_t len,
    const std::string& serviceType = "_tailremote._tcp.local");

std::vector<TailnetPeer> mergeLanPeers(
    std::vector<TailnetPeer> existing,
    const std::vector<DiscoveredLanPeer>& lanCandidates,
    const std::string& selfDeviceId,
    const std::vector<std::string>& selfIPs,
    uint16_t selfDirectPort);

class DirectMdnsBrowser {
public:
    DirectMdnsBrowser();
    ~DirectMdnsBrowser();

    DirectMdnsBrowser(const DirectMdnsBrowser&) = delete;
    DirectMdnsBrowser& operator=(const DirectMdnsBrowser&) = delete;

    void start();
    void stop();

    std::vector<TailnetPeer> discoverPeers(
        bool forceRefresh,
        const std::string& selfDeviceId,
        const std::vector<std::string>& selfIPs,
        uint16_t selfDirectPort);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace tv
