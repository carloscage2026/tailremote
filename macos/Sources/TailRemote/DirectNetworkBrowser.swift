import Foundation
import Network

final class DirectNetworkBrowser: @unchecked Sendable {
    static let shared = DirectNetworkBrowser()

    struct Candidate: Sendable, Equatable {
        let endpointKey: String
        let displayName: String
        let os: String
        let deviceId: String?
        let host: String
        let port: UInt16
        let scheme: String
        let tailscaleURL: String?
    }

    private let queue = DispatchQueue(label: "TailRemote.DirectBonjourBrowser")
    private let lock = NSLock()
    private var browser: NWBrowser?
    private var candidates: [String: Candidate] = [:]
    private var started = false

    deinit {
        stop()
    }

    static func isUsableLanIPv4(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        var addr = in_addr()
        guard trimmed.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return false }
        let hostOrder = UInt32(bigEndian: addr.s_addr)
        let first = (hostOrder >> 24) & 0xFF
        if first == 0 || first == 127 || first >= 224 { return false }
        // Exclude link-local 169.254.0.0/16 and RFC 2544 benchmark/TUN 198.18.0.0/15
        let second = (hostOrder >> 16) & 0xFF
        if first == 169 && second == 254 { return false }
        if first == 198 && (second == 18 || second == 19) { return false }
        return true
    }

    static func parseCandidate(endpointKey: String, serviceName: String, txt: [String: String]) -> Candidate? {
        let host = (txt["host"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let portStr = (txt["port"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let rawScheme = (txt["scheme"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let scheme = rawScheme.isEmpty ? "http" : rawScheme
        let tsURL = txt["url"]?.trimmingCharacters(in: .whitespacesAndNewlines)

        guard scheme == "http" || scheme == "https",
              let port = UInt16(portStr), port > 0,
              isUsableLanIPv4(host) else {
            return nil
        }

        let name = (txt["name"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let displayName = name.isEmpty ? serviceName : name
        let os = (txt["os"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let rawId = txt["id"]?.trimmingCharacters(in: .whitespacesAndNewlines)
        let deviceId = (rawId?.isEmpty == false) ? rawId : nil

        return Candidate(
            endpointKey: endpointKey,
            displayName: displayName.isEmpty ? host : displayName,
            os: os,
            deviceId: deviceId,
            host: host,
            port: port,
            scheme: scheme,
            tailscaleURL: (tsURL?.isEmpty == false) ? tsURL : nil
        )
    }

    static func mergeLanPeers(
        existing: [DesktopPeer],
        lanPeers: [DesktopPeer]
    ) -> [DesktopPeer] {
        guard !lanPeers.isEmpty else { return existing }
        var merged = existing
        var seenLanIDs = Set<String>()
        var seenLanURLs = Set<String>()
        var changed = false

        for lp in lanPeers {
            let devKey = lp.deviceId?.lowercased()
            let urlKey = lp.url?.absoluteString.lowercased()
            if let devKey, seenLanIDs.contains(devKey) { continue }
            if let urlKey, seenLanURLs.contains(urlKey) { continue }

            var skipOnlineDup = false
            var replaceIdx: Int?
            if let devKey {
                for (i, cur) in merged.enumerated() {
                    if let curDev = cur.deviceId?.lowercased(), curDev == devKey {
                        if cur.available {
                            skipOnlineDup = true
                            break
                        }
                        replaceIdx = i
                    }
                }
            }
            if skipOnlineDup { continue }

            if let replaceIdx {
                merged[replaceIdx] = lp
            } else {
                merged.append(lp)
            }
            if let devKey { seenLanIDs.insert(devKey) }
            if let urlKey { seenLanURLs.insert(urlKey) }
            changed = true
        }

        if changed {
            merged.sort { lhs, rhs in
                if lhs.available != rhs.available { return lhs.available && !rhs.available }
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            }
        }
        return merged
    }

    func start() {
        lock.lock()
        if started {
            lock.unlock()
            return
        }
        started = true
        let params = NWParameters.tcp
        params.includePeerToPeer = true
        let descriptor = NWBrowser.Descriptor.bonjourWithTXTRecord(
            type: "_tailremote._tcp",
            domain: "local."
        )
        let nwBrowser = NWBrowser(for: descriptor, using: params)
        self.browser = nwBrowser
        lock.unlock()

        nwBrowser.browseResultsChangedHandler = { [weak self] results, _ in
            guard let self else { return }
            var next: [String: Candidate] = [:]
            for result in results {
                guard case .service(let name, let type, let domain, _) = result.endpoint else {
                    continue
                }
                guard case .bonjour(let txtRecord) = result.metadata else {
                    continue
                }
                let key = "\(name).\(type).\(domain)"
                if let cand = Self.parseCandidate(endpointKey: key, serviceName: name, txt: txtRecord.dictionary) {
                    next[key] = cand
                }
            }
            self.lock.withLock {
                self.candidates = next
            }
        }
        nwBrowser.stateUpdateHandler = { [weak self] state in
            if case .failed = state {
                self?.lock.withLock {
                    self?.browser?.cancel()
                    self?.browser = nil
                    self?.started = false
                }
            }
        }
        nwBrowser.start(queue: queue)
    }

    func stop() {
        let active: NWBrowser? = lock.withLock {
            let b = browser
            browser = nil
            started = false
            candidates.removeAll()
            return b
        }
        active?.cancel()
    }

    private func probeTCP(host: String, port: UInt16, timeout: TimeInterval = 0.8, completion: @escaping @Sendable (Int?) -> Void) {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            completion(nil)
            return
        }
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
        let finished = NSLock()
        var done = false
        let startedAt = CFAbsoluteTimeGetCurrent()
        let finish: @Sendable (Int?) -> Void = { ms in
            let shouldComplete = finished.withLock { () -> Bool in
                guard !done else { return false }
                done = true
                return true
            }
            guard shouldComplete else { return }
            conn.cancel()
            completion(ms)
        }
        conn.stateUpdateHandler = { state in
            switch state {
            case .ready:
                let ms = max(1, Int(((CFAbsoluteTimeGetCurrent() - startedAt) * 1000).rounded()))
                finish(ms)
            case .failed, .cancelled:
                finish(nil)
            default:
                break
            }
        }
        conn.start(queue: queue)
        queue.asyncAfter(deadline: .now() + timeout) {
            finish(nil)
        }
    }

    func discoverPeers(
        selfDeviceId: String?,
        selfIPs: Set<String>,
        selfDirectPort: UInt16?,
        waitIfEmpty: Bool = false,
        completion: @escaping @Sendable ([DesktopPeer]) -> Void
    ) {
        start()
        let runProbe: @Sendable () -> Void = { [weak self] in
            guard let self else {
                completion([])
                return
            }
            let snapshot = self.lock.withLock { Array(self.candidates.values) }
            let filtered = snapshot.filter { cand in
                if let selfId = selfDeviceId?.lowercased(),
                   let cid = cand.deviceId?.lowercased(),
                   !selfId.isEmpty && selfId == cid {
                    return false
                }
                if let selfDirectPort, selfDirectPort > 0,
                   cand.port == selfDirectPort && selfIPs.contains(cand.host) {
                    return false
                }
                return true
            }
            guard !filtered.isEmpty else {
                completion([])
                return
            }

            let group = DispatchGroup()
            let collectorLock = NSLock()
            var alive: [DesktopPeer] = []

            for cand in filtered {
                guard let url = URL(string: "\(cand.scheme)://\(cand.host):\(cand.port)") else { continue }
                group.enter()
                self.probeTCP(host: cand.host, port: cand.port) { latencyMs in
                    if let latencyMs {
                        let peerID = cand.deviceId.map { "lan:\($0)" } ?? "lan:\(cand.host):\(cand.port)"
                        let lowerOS = cand.os.lowercased()
                        let deviceType = (lowerOS == "ios" || lowerOS == "android") ? "phone" : "laptop"
                        let peer = DesktopPeer(
                            id: peerID,
                            deviceId: cand.deviceId,
                            name: cand.displayName,
                            hostName: cand.displayName,
                            available: true,
                            latencyMs: latencyMs,
                            networkPath: "lan",
                            viewing: false,
                            deviceType: deviceType,
                            url: url
                        )
                        collectorLock.withLock {
                            alive.append(peer)
                        }
                    }
                    group.leave()
                }
            }
            group.notify(queue: DispatchQueue.global(qos: .utility)) {
                let result = collectorLock.withLock { alive }
                completion(result)
            }
        }

        let isEmpty = lock.withLock { candidates.isEmpty }
        if waitIfEmpty && isEmpty {
            queue.asyncAfter(deadline: .now() + .milliseconds(250), execute: runProbe)
        } else {
            runProbe()
        }
    }
}
