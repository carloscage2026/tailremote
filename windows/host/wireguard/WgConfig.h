#pragma once
#include "Json.h"
#include <tailwg.h>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace tv::wg {

struct WgPeerConfig {
    std::string name;
    std::string publicKey;
    std::string presharedKey;
    std::string endpoint; // "host:port" or empty for roaming
    std::vector<std::string> allowedIps;
    uint16_t persistentKeepalive = 25;
};

struct WgConfig {
    static constexpr uint16_t kDefaultListenPort = TAILWG_DEFAULT_PORT;
    static constexpr uint16_t kDefaultHttpPort = TAILWG_DEFAULT_HTTP_PORT;
    static constexpr uint16_t kDefaultMtu = TAILWG_DEFAULT_MTU;

    bool enabled = false;
    std::string privateKey;
    std::string publicKey; // derived from privateKey for convenience
    std::string address = "10.77.0.1/24";
    uint16_t listenPort = kDefaultListenPort;
    uint16_t httpPort = kDefaultHttpPort;
    uint16_t mtu = kDefaultMtu;
    bool enableRelayForwarding = true;
    std::vector<WgPeerConfig> peers;

    std::string localIp() const;
    uint8_t localPrefixLen() const;
};

bool isValidWgPort(int port);
bool ensureWgKeys(WgConfig& cfg, std::string* err = nullptr);
std::string derivePublicKey(std::string_view privateKeyB64);

WgConfig parseWgConfig(JsonVal root);
WgConfig loadWgConfig();
bool saveWgConfig(const WgConfig& cfg, std::string* err = nullptr);
void writeWgConfigJson(MutJsonVal out, const WgConfig& cfg, bool includePrivate);

bool toTailwgConfig(const WgConfig& cfg, tailwg_config_t& out, std::string* err = nullptr);
bool fromTailwgConfig(const tailwg_config_t& in, WgConfig& cfg);

bool importWgConfText(std::string_view text, WgConfig& cfg, std::string* err = nullptr);
std::string exportWgConfText(const WgConfig& cfg, bool includePrivate);
std::string formatPeerSnippet(const WgConfig& cfg, std::string_view endpointHostPort, std::string_view name = {});

// Returns /32 IPv4 addresses declared in AllowedIPs for direct probing.
std::vector<std::string> extractPeerTargetIps(const WgPeerConfig& peer);
// Returns true if the peer routes a subnet broader than /32 (potential hub/relay).
bool peerIsHubCandidate(const WgPeerConfig& peer);

} // namespace tv::wg
