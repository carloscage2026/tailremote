#pragma once
#include "WgConfig.h"
#include "Tailnet.h"
#include <winsock2.h>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace tv::wg {

struct WgInboundPeer {
    std::string ip;
    std::string publicKey;
};

struct WgPeerStatusRow {
    std::string name;
    std::string publicKey;
    std::string endpoint;
    std::vector<std::string> allowedIps;
    bool connected = false;
    uint64_t lastHandshakeMs = 0;
    uint64_t rxBytes = 0;
    uint64_t txBytes = 0;
    std::string gatewayUrl;
    std::string targetIp;
};

struct WgStatusSnapshot {
    bool enabled = false;
    bool listening = false;
    std::string localIp;
    std::string address;
    uint16_t listenPort = 0;
    uint16_t httpPort = 0;
    std::string publicKey;
    std::string error;
    std::vector<WgPeerStatusRow> peers;
};

struct WgRuntimeOptions {
    uint16_t localHttpTargetPort = 0; // local 127.0.0.1 port of Host's wgHttpServer (0 = outbound-only)
    bool loopbackOnly = false;        // bind WG UDP socket to 127.0.0.1 (for unit/E2E tests)
};

class Runtime {
public:
    Runtime();
    ~Runtime();
    Runtime(const Runtime&) = delete;
    Runtime& operator=(const Runtime&) = delete;

    bool start(const WgConfig& cfg, const WgRuntimeOptions& opts, std::string* err = nullptr);
    void stop();
    bool running() const { return running_.load(std::memory_order_acquire); }
    uint16_t boundUdpPort() const { return boundUdpPort_.load(std::memory_order_acquire); }

    // Inbound host HTTP auth lookup: returns WG peer identity for a loopback client port.
    std::optional<WgInboundPeer> lookupInboundPeer(int clientLoopbackPort) const;

    // Inbound host WebRTC UDP port allowlist (registered per active WG Session).
    void registerSessionUdpPort(uint16_t rtcLocalPort);
    void unregisterSessionUdpPort(uint16_t rtcLocalPort);

    // Returns (or allocates) a local 127.0.0.1 gateway port for the given peer WG IP.
    uint16_t ensureGatewayPort(const std::string& peerIp);

    // Sends an HTTP GET over the userspace WireGuard TCP stack and returns status + body.
    bool httpGet(const std::string& peerIp,
                 uint16_t port,
                 const std::string& path,
                 int timeoutMs,
                 int& statusOut,
                 std::string& bodyOut);

    // Discovers reachable TailRemote peers over WireGuard (direct /32 + hub mesh-peers).
    std::vector<TailnetPeer> discoverPeers(bool forceRefresh = false);

    WgStatusSnapshot statusSnapshot() const;

private:
    struct Impl;
    std::shared_ptr<Impl> acquireImpl() const;
    mutable std::mutex implMu_;
    std::shared_ptr<Impl> impl_;
    std::atomic_bool running_{false};
    std::atomic<uint16_t> boundUdpPort_{0};
};

} // namespace tv::wg
