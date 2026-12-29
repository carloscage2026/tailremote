#pragma once
#include <cstdint>
#include <string>

namespace tv::wg {

// Extracts the remote IPv4 host candidate (ip, port) from a TailRTC SDP answer
// and rewrites it (plus matching c= and non-zero m= lines) to localIp:localPort.
bool rewriteAnswerSdpForGateway(const std::string& sdp,
                                std::string& remoteIpOut,
                                uint16_t& remotePortOut,
                                const std::string& localIp,
                                uint16_t localPort,
                                std::string& rewrittenOut);

// Extracts the first remote IPv4 host candidate (ip, port) without rewriting.
bool extractRemoteCandidate(const std::string& sdp,
                            std::string& remoteIpOut,
                            uint16_t& remotePortOut);

} // namespace tv::wg
