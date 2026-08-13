//
//  Netwatch
//  Copyright (c) 2026 Precious O. All rights reserved.
//  Author: Precious O.
//  License: All rights reserved
//

import Foundation

enum DomainFlowReaderError: Error, LocalizedError {
    case nettopFailed(Int32, String)
    case invalidOutput

    var errorDescription: String? {
        switch self {
        case .nettopFailed(let status, let message):
            return "Unable to sample domain flows with nettop (\(status)): \(message)"
        case .invalidOutput:
            return "Unable to parse nettop flow output"
        }
    }
}

struct DomainFlowCounter: Equatable {
    var flowHash: String
    var domain: String
    var domainHash: String
    var receivedTotal: UInt64
    var sentTotal: UInt64
    var confidence: Int
}

private struct ProcessAlias {
    var prefix: String
    var displayName: String
}

final class DomainFlowReader {
    var commandURL = URL(fileURLWithPath: "/usr/bin/nettop")
    var excludedInterfacePrefixes = NetworkCounterReader.defaultExcludedPrefixes

    private static let processAliases: [ProcessAlias] = [
        ProcessAlias(prefix: "google chrome", displayName: "Chrome"),
        ProcessAlias(prefix: "chrome", displayName: "Chrome"),
        ProcessAlias(prefix: "firefox", displayName: "Firefox"),
        ProcessAlias(prefix: "safari", displayName: "Safari"),
        ProcessAlias(prefix: "microsoft edge", displayName: "Edge"),
        ProcessAlias(prefix: "brave browser", displayName: "Brave"),
        ProcessAlias(prefix: "brave", displayName: "Brave"),
        ProcessAlias(prefix: "opera", displayName: "Opera"),
        ProcessAlias(prefix: "arc", displayName: "Arc"),
        ProcessAlias(prefix: "orion", displayName: "Orion"),
        ProcessAlias(prefix: "codex", displayName: "Codex"),
        ProcessAlias(prefix: "chatgpt", displayName: "ChatGPT"),
        ProcessAlias(prefix: "claude", displayName: "Claude"),
        ProcessAlias(prefix: "com.anthropic.claude", displayName: "Claude"),
        ProcessAlias(prefix: "perplexity", displayName: "Perplexity"),
        ProcessAlias(prefix: "poe", displayName: "Poe"),
        ProcessAlias(prefix: "gemini", displayName: "Gemini"),
        ProcessAlias(prefix: "google gemini", displayName: "Gemini"),
        ProcessAlias(prefix: "microsoft copilot", displayName: "Copilot"),
        ProcessAlias(prefix: "copilot", displayName: "Copilot"),
        ProcessAlias(prefix: "windsurf", displayName: "Windsurf"),
        ProcessAlias(prefix: "continue", displayName: "Continue"),
        ProcessAlias(prefix: "ollama", displayName: "Ollama"),
        ProcessAlias(prefix: "lm studio", displayName: "LM Studio"),
        ProcessAlias(prefix: "jan", displayName: "Jan"),
        ProcessAlias(prefix: "code", displayName: "VS Code"),
        ProcessAlias(prefix: "visual studio code", displayName: "VS Code"),
        ProcessAlias(prefix: "cursor", displayName: "Cursor"),
        ProcessAlias(prefix: "zed", displayName: "Zed"),
        ProcessAlias(prefix: "xcode", displayName: "Xcode"),
        ProcessAlias(prefix: "terminal", displayName: "Terminal"),
        ProcessAlias(prefix: "iterm2", displayName: "iTerm"),
        ProcessAlias(prefix: "warp", displayName: "Warp"),
        ProcessAlias(prefix: "slack", displayName: "Slack"),
        ProcessAlias(prefix: "discord", displayName: "Discord"),
        ProcessAlias(prefix: "telegram", displayName: "Telegram"),
        ProcessAlias(prefix: "whatsapp", displayName: "WhatsApp"),
        ProcessAlias(prefix: "signal", displayName: "Signal"),
        ProcessAlias(prefix: "messenger", displayName: "Messenger"),
        ProcessAlias(prefix: "microsoft teams", displayName: "Teams"),
        ProcessAlias(prefix: "teams", displayName: "Teams"),
        ProcessAlias(prefix: "zoom", displayName: "Zoom"),
        ProcessAlias(prefix: "skype", displayName: "Skype"),
        ProcessAlias(prefix: "notion", displayName: "Notion"),
        ProcessAlias(prefix: "obsidian", displayName: "Obsidian"),
        ProcessAlias(prefix: "figma", displayName: "Figma"),
        ProcessAlias(prefix: "linear", displayName: "Linear"),
        ProcessAlias(prefix: "github desktop", displayName: "GitHub Desktop"),
        ProcessAlias(prefix: "postman", displayName: "Postman"),
        ProcessAlias(prefix: "insomnia", displayName: "Insomnia"),
        ProcessAlias(prefix: "raycast", displayName: "Raycast"),
        ProcessAlias(prefix: "mail", displayName: "Mail"),
        ProcessAlias(prefix: "messages", displayName: "Messages"),
        ProcessAlias(prefix: "facetime", displayName: "FaceTime"),
        ProcessAlias(prefix: "spotify", displayName: "Spotify"),
        ProcessAlias(prefix: "music", displayName: "Music"),
        ProcessAlias(prefix: "podcasts", displayName: "Podcasts"),
        ProcessAlias(prefix: "dropbox", displayName: "Dropbox"),
        ProcessAlias(prefix: "onedrive", displayName: "OneDrive"),
        ProcessAlias(prefix: "google drive", displayName: "Google Drive"),
        ProcessAlias(prefix: "drivefs", displayName: "Google Drive"),
        ProcessAlias(prefix: "tailscale", displayName: "Tailscale"),
        ProcessAlias(prefix: "nordvpn", displayName: "NordVPN"),
        ProcessAlias(prefix: "protonvpn", displayName: "Proton VPN"),
        ProcessAlias(prefix: "app store", displayName: "App Store"),
        ProcessAlias(prefix: "softwareupdated", displayName: "Software Update"),
        ProcessAlias(prefix: "nsurlsessiond", displayName: "System downloads"),
        ProcessAlias(prefix: "cloudd", displayName: "iCloud"),
        ProcessAlias(prefix: "bird", displayName: "iCloud Drive"),
        ProcessAlias(prefix: "icloud", displayName: "iCloud"),
        ProcessAlias(prefix: "mdnsresponder", displayName: "DNS"),
        ProcessAlias(prefix: "apsd", displayName: "Apple Push"),
        ProcessAlias(prefix: "rapportd", displayName: "Apple devices"),
        ProcessAlias(prefix: "sharingd", displayName: "Sharing"),
        ProcessAlias(prefix: "trustd", displayName: "Certificate checks"),
        ProcessAlias(prefix: "syspolicyd", displayName: "Security checks"),
        ProcessAlias(prefix: "docker", displayName: "Docker"),
        ProcessAlias(prefix: "com.docker", displayName: "Docker"),
        ProcessAlias(prefix: "node", displayName: "Node"),
        ProcessAlias(prefix: "python", displayName: "Python"),
        ProcessAlias(prefix: "ruby", displayName: "Ruby"),
        ProcessAlias(prefix: "java", displayName: "Java"),
        ProcessAlias(prefix: "go", displayName: "Go"),
        ProcessAlias(prefix: "curl", displayName: "curl"),
        ProcessAlias(prefix: "wget", displayName: "wget"),
        ProcessAlias(prefix: "ssh", displayName: "SSH")
    ]

    private var reverseCache: [String: DomainResolution] = [:]
    private var browserDomainIndex = BrowserDomainIndex()
    private(set) var attributionReport = DomainAttributionReport()

    func read() throws -> [DomainFlowCounter] {
        let process = Process()
        process.executableURL = commandURL
        process.arguments = [
            "-L",
            "1",
            "-J",
            "interface,state,bytes_in,bytes_out",
            "-x"
        ]

        let outputPipe = Pipe()
        let errorPipe = Pipe()
        process.standardOutput = outputPipe
        process.standardError = errorPipe

        try process.run()
        process.waitUntilExit()

        let output = String(data: outputPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        let errorOutput = String(data: errorPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""

        guard process.terminationStatus == 0 else {
            throw DomainFlowReaderError.nettopFailed(process.terminationStatus, errorOutput)
        }

        let browserIndex = browserDomainIndex.load()
        return parse(output, browserIndex: browserIndex)
    }

    private func parse(_ output: String, browserIndex: BrowserDomainSnapshot) -> [DomainFlowCounter] {
        let lines = output.split(whereSeparator: \.isNewline).map(String.init)
        guard let header = lines.first else {
            return []
        }

        let headers = parseCSVLine(header)
        guard
            let interfaceIndex = headers.firstIndex(of: "interface"),
            let receivedIndex = headers.firstIndex(of: "bytes_in"),
            let sentIndex = headers.firstIndex(of: "bytes_out")
        else {
            return []
        }

        var counters: [DomainFlowCounter] = []
        var report = DomainAttributionReport()
        var currentProcessName = "Unresolved"
        for line in lines.dropFirst() {
            let columns = parseCSVLine(line)
            guard let descriptor = columns.first else {
                continue
            }

            if !isFlowDescriptor(descriptor) {
                if let processName = processName(from: descriptor) {
                    currentProcessName = processName
                }
                continue
            }

            let interfaceName = value(at: interfaceIndex, in: columns)
            guard !shouldExclude(interfaceName) else {
                continue
            }

            let receivedTotal = UInt64(value(at: receivedIndex, in: columns)) ?? 0
            let sentTotal = UInt64(value(at: sentIndex, in: columns)) ?? 0
            guard receivedTotal > 0 || sentTotal > 0 else {
                continue
            }

            guard
                let remoteEndpoint = descriptor.components(separatedBy: "<->").last,
                let remoteHost = remoteHost(from: remoteEndpoint),
                let resolution = resolve(
                    remoteHost,
                    processName: currentProcessName,
                    browserIndex: browserIndex
                )
            else {
                continue
            }

            report.record(resolution.source)
            let flowHash = StableHasher.hexDigest("\(descriptor.lowercased())|\(interfaceName.lowercased())")
            counters.append(DomainFlowCounter(
                flowHash: flowHash,
                domain: resolution.domain,
                domainHash: StableHasher.hexDigest(resolution.domain),
                receivedTotal: receivedTotal,
                sentTotal: sentTotal,
                confidence: resolution.confidence
            ))
        }

        attributionReport = report
        return counters
    }

    private func processName(from descriptor: String) -> String? {
        let trimmed = descriptor.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed != "," else {
            return nil
        }

        let parts = trimmed.split(separator: ".")
        guard parts.count > 1, parts.last?.allSatisfy(\.isNumber) == true else {
            return trimmed
        }

        return friendlyProcessName(String(parts.dropLast().joined(separator: ".")))
    }

    private func friendlyProcessName(_ processName: String) -> String {
        let cleanedName = cleanProcessName(processName)
        let lowercased = cleanedName.lowercased()

        if let alias = Self.processAliases
            .filter({ lowercased.hasPrefix($0.prefix) })
            .max(by: { $0.prefix.count < $1.prefix.count }) {
            return alias.displayName
        }

        return cleanedName
    }

    private func cleanProcessName(_ processName: String) -> String {
        var cleanedName = processName.trimmingCharacters(in: .whitespacesAndNewlines)
        let suffixes = [
            " Helper (Renderer)",
            " Helper (GPU)",
            " Helper (Plugin)",
            " Helper",
            " Web Content",
            " Networking",
            " Networking Helper"
        ]

        var didRemoveSuffix = true
        while didRemoveSuffix {
            didRemoveSuffix = false
            for suffix in suffixes where cleanedName.hasSuffix(suffix) {
                cleanedName.removeLast(suffix.count)
                didRemoveSuffix = true
            }
        }

        return cleanedName.isEmpty ? processName : cleanedName
    }

    private func isFlowDescriptor(_ value: String) -> Bool {
        let lowercased = value.lowercased()
        return (lowercased.hasPrefix("tcp") || lowercased.hasPrefix("udp")) && lowercased.contains("<->")
    }

    private func remoteHost(from endpoint: String) -> String? {
        var value = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty, value != "*:*", value != "*.*" else {
            return nil
        }

        if value.contains("::") {
            if let dotIndex = value.lastIndex(of: ".") {
                value = String(value[..<dotIndex])
            }
            return value
        }

        if let colonIndex = value.lastIndex(of: ":") {
            return String(value[..<colonIndex])
        }

        let components = value.split(separator: ".")
        if components.count > 1, components.last?.allSatisfy(\.isNumber) == true {
            return components.dropLast().joined(separator: ".")
        }

        return value
    }

    private func resolve(
        _ host: String,
        processName: String,
        browserIndex: BrowserDomainSnapshot
    ) -> DomainResolution? {
        let normalizedHost = host
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()

        guard !normalizedHost.isEmpty, normalizedHost != "*", normalizedHost != "localhost" else {
            return nil
        }

        if isLikelyIPAddress(normalizedHost) {
            if let cached = reverseCache[normalizedHost] {
                return cached
            }

            if let resolution = reverseResolvedDomain(for: normalizedHost) {
                reverseCache[normalizedHost] = resolution
                return resolution
            }

            if let browserHint = browserIndex.hint(for: processName, ipAddress: normalizedHost) {
                return DomainResolution(
                    domain: browserHint.displayName,
                    confidence: browserHint.confidence,
                    source: browserHint.source
                )
            }

            return DomainResolution(
                domain: "\(processName) unresolved",
                confidence: 25,
                source: .unresolved
            )
        }

        let domain = registrableDomain(from: normalizedHost)
        return DomainResolution(
            domain: domain,
            confidence: normalizedHost.hasSuffix(".local") ? 55 : 85,
            source: .directHost
        )
    }

    private func reverseResolvedDomain(for ipAddress: String) -> DomainResolution? {
        var storage = sockaddr_storage()
        let family: Int32 = ipAddress.contains(":") ? AF_INET6 : AF_INET
        let result = withUnsafeMutablePointer(to: &storage) { pointer -> Int32 in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPointer in
                if family == AF_INET {
                    var address = sockaddr_in()
                    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                    address.sin_family = UInt8(AF_INET)
                    guard inet_pton(AF_INET, ipAddress, &address.sin_addr) == 1 else {
                        return -1
                    }
                    memcpy(sockaddrPointer, &address, MemoryLayout<sockaddr_in>.size)
                } else {
                    var address = sockaddr_in6()
                    address.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
                    address.sin6_family = UInt8(AF_INET6)
                    guard inet_pton(AF_INET6, ipAddress, &address.sin6_addr) == 1 else {
                        return -1
                    }
                    memcpy(sockaddrPointer, &address, MemoryLayout<sockaddr_in6>.size)
                }
                return 0
            }
        }
        guard result == 0 else {
            return nil
        }

        var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let lookupResult = withUnsafePointer(to: &storage) { pointer -> Int32 in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPointer in
                getnameinfo(
                    sockaddrPointer,
                    socklen_t(sockaddrPointer.pointee.sa_len),
                    &hostBuffer,
                    socklen_t(hostBuffer.count),
                    nil,
                    0,
                    NI_NAMEREQD
                )
            }
        }

        guard lookupResult == 0 else {
            return nil
        }

        let endIndex = hostBuffer.firstIndex(of: 0) ?? hostBuffer.endIndex
        let hostBytes = hostBuffer[..<endIndex].map { UInt8(bitPattern: $0) }
        let host = String(decoding: hostBytes, as: UTF8.self).lowercased()
        guard !isLikelyIPAddress(host) else {
            return nil
        }

        return DomainResolution(
            domain: registrableDomain(from: host),
            confidence: 60,
            source: .reverseDNS
        )
    }

    private func registrableDomain(from host: String) -> String {
        let trimmed = host.trimmingCharacters(in: CharacterSet(charactersIn: "."))
        let parts = trimmed.split(separator: ".").map(String.init)
        guard parts.count > 2 else {
            return trimmed
        }

        let suffix = parts.suffix(2).joined(separator: ".")
        let multipartSuffixes: Set<String> = [
            "co.uk",
            "com.au",
            "com.br",
            "com.ng",
            "co.jp",
            "com.cn"
        ]

        if multipartSuffixes.contains(suffix), parts.count > 3 {
            return parts.suffix(3).joined(separator: ".")
        }

        return suffix
    }

    private func shouldExclude(_ interfaceName: String) -> Bool {
        let lowercasedName = interfaceName.lowercased()
        return excludedInterfacePrefixes.contains { lowercasedName.hasPrefix($0) }
    }

    private func isLikelyIPAddress(_ value: String) -> Bool {
        value.allSatisfy { $0.isNumber || $0 == "." } || value.contains(":")
    }

    private func value(at index: Int, in columns: [String]) -> String {
        guard columns.indices.contains(index) else {
            return ""
        }
        return columns[index]
    }

    private func parseCSVLine(_ line: String) -> [String] {
        var values: [String] = []
        var current = ""
        var isQuoted = false
        var index = line.startIndex

        while index < line.endIndex {
            let character = line[index]
            if character == "\"" {
                let nextIndex = line.index(after: index)
                if isQuoted, nextIndex < line.endIndex, line[nextIndex] == "\"" {
                    current.append("\"")
                    index = line.index(after: nextIndex)
                    continue
                } else {
                    isQuoted.toggle()
                }
            } else if character == ",", !isQuoted {
                values.append(current)
                current = ""
            } else {
                current.append(character)
            }
            index = line.index(after: index)
        }

        values.append(current)
        return values
    }
}

struct DomainAttributionReport: Equatable {
    private(set) var directHostCount = 0
    private(set) var reverseDNSCount = 0
    private(set) var browserIPCount = 0
    private(set) var browserSharedCount = 0
    private(set) var browserActiveCount = 0
    private(set) var unresolvedCount = 0

    var resolvedCount: Int {
        directHostCount + reverseDNSCount + browserIPCount + browserSharedCount + browserActiveCount
    }

    var totalCount: Int {
        resolvedCount + unresolvedCount
    }

    mutating func record(_ source: DomainAttributionSource) {
        switch source {
        case .directHost:
            directHostCount += 1
        case .reverseDNS:
            reverseDNSCount += 1
        case .browserIP:
            browserIPCount += 1
        case .browserShared:
            browserSharedCount += 1
        case .browserActive:
            browserActiveCount += 1
        case .unresolved:
            unresolvedCount += 1
        }
    }

    func statusText(sampleInterval: TimeInterval) -> String {
        guard totalCount > 0 else {
            return "No external domain flows"
        }

        var parts: [String] = []
        append("host", directHostCount, to: &parts)
        append("reverse DNS", reverseDNSCount, to: &parts)
        append("browser DNS", browserIPCount, to: &parts)
        append("browser shared", browserSharedCount, to: &parts)
        append("active tab", browserActiveCount, to: &parts)
        append("unresolved", unresolvedCount, to: &parts)
        return "Every \(Int(sampleInterval))s: " + parts.joined(separator: ", ")
    }

    private func append(_ label: String, _ count: Int, to parts: inout [String]) {
        guard count > 0 else {
            return
        }
        parts.append("\(count) \(label)")
    }
}

enum DomainAttributionSource: Equatable {
    case directHost
    case reverseDNS
    case browserIP
    case browserShared
    case browserActive
    case unresolved
}

private struct BrowserDomainHint {
    var displayName: String
    var confidence: Int
    var source: DomainAttributionSource
}

private struct BrowserDomainSnapshot {
    var observationsByProcess: [String: [BrowserDomainObservation]]
    var ipToDomainsByProcess: [String: [String: Set<String>]]

    func hint(for processName: String, ipAddress: String) -> BrowserDomainHint? {
        guard let observations = observationsByProcess[processName], !observations.isEmpty else {
            return nil
        }

        let domainCandidates = ipToDomainsByProcess[processName]?[ipAddress] ?? []
        if domainCandidates.count == 1, let domain = domainCandidates.first {
            return BrowserDomainHint(
                displayName: "\(processName): \(domain)",
                confidence: 70,
                source: .browserIP
            )
        }

        if domainCandidates.count > 1,
           let domain = strongestDomain(in: domainCandidates, observations: observations) {
            return BrowserDomainHint(
                displayName: "\(processName): \(domain)",
                confidence: 55,
                source: .browserShared
            )
        }

        if let active = observations.first(where: \.isActive) {
            return BrowserDomainHint(
                displayName: "\(processName): \(active.domain)",
                confidence: 38,
                source: .browserActive
            )
        }

        return nil
    }

    private func strongestDomain(
        in candidates: Set<String>,
        observations: [BrowserDomainObservation]
    ) -> String? {
        observations
            .filter { candidates.contains($0.domain) }
            .max { lhs, rhs in
                if lhs.score == rhs.score {
                    return lhs.lastSeenAt < rhs.lastSeenAt
                }
                return lhs.score < rhs.score
            }?
            .domain
    }
}

private struct BrowserDomainObservation {
    var domain: String
    var firstSeenAt: Date
    var lastSeenAt: Date
    var observationCount: Int
    var activeCount: Int
    var isActive: Bool

    var score: Double {
        let recency = max(0, 1_800 - Date().timeIntervalSince(lastSeenAt)) / 1_800
        return Double(observationCount) + (Double(activeCount) * 2) + recency
    }

    mutating func observe(at date: Date, isActive: Bool) {
        lastSeenAt = date
        observationCount += 1
        self.isActive = isActive
        if isActive {
            activeCount += 1
        }
    }
}

private struct BrowserDomainIndex {
    private var observationsByProcess: [String: [String: BrowserDomainObservation]] = [:]
    private var resolvedIPsByProcess: [String: [String: Set<String>]] = [:]
    private var cachedSnapshot = BrowserDomainSnapshot(observationsByProcess: [:], ipToDomainsByProcess: [:])
    private var lastLoadedAt: Date?

    mutating func load() -> BrowserDomainSnapshot {
        let now = Date()
        if let lastLoadedAt, now.timeIntervalSince(lastLoadedAt) < 15 {
            return cachedSnapshot
        }

        for sample in BrowserURLSampler.samples() {
            observe(sample, at: now)
        }

        prune(before: now.addingTimeInterval(-1_800))
        cachedSnapshot = BrowserDomainSnapshot(
            observationsByProcess: observationsByProcess.mapValues { observations in
                observations.values.sorted { lhs, rhs in
                    if lhs.isActive != rhs.isActive {
                        return lhs.isActive
                    }
                    if lhs.score == rhs.score {
                        return lhs.lastSeenAt > rhs.lastSeenAt
                    }
                    return lhs.score > rhs.score
                }
            },
            ipToDomainsByProcess: invertResolvedIPsByProcess()
        )
        lastLoadedAt = now
        return cachedSnapshot
    }

    private mutating func observe(_ sample: BrowserURLSample, at date: Date) {
        var observations = observationsByProcess[sample.processName] ?? [:]

        for domain in sample.domains {
            let isActive = domain == sample.activeDomain
            if var observation = observations[domain] {
                observation.observe(at: date, isActive: isActive)
                observations[domain] = observation
            } else {
                observations[domain] = BrowserDomainObservation(
                    domain: domain,
                    firstSeenAt: date,
                    lastSeenAt: date,
                    observationCount: 1,
                    activeCount: isActive ? 1 : 0,
                    isActive: isActive
                )
            }

            if resolvedIPsByProcess[sample.processName]?[domain] == nil {
                let addresses = IPAddressResolver.resolve(domain: domain)
                if !addresses.isEmpty {
                    var processMap = resolvedIPsByProcess[sample.processName] ?? [:]
                    processMap[domain] = addresses
                    resolvedIPsByProcess[sample.processName] = processMap
                }
            }
        }

        observationsByProcess[sample.processName] = observations
    }

    private mutating func prune(before cutoff: Date) {
        for (processName, observations) in observationsByProcess {
            observationsByProcess[processName] = observations.filter { _, observation in
                observation.lastSeenAt >= cutoff
            }
            if observationsByProcess[processName]?.isEmpty == true {
                observationsByProcess.removeValue(forKey: processName)
                resolvedIPsByProcess.removeValue(forKey: processName)
            }
        }

        for (processName, resolvedIPs) in resolvedIPsByProcess {
            let knownDomains = Set((observationsByProcess[processName] ?? [:]).keys)
            resolvedIPsByProcess[processName] = resolvedIPs.filter { domain, _ in
                knownDomains.contains(domain)
            }
        }
    }

    private func invertResolvedIPsByProcess() -> [String: [String: Set<String>]] {
        var inverted: [String: [String: Set<String>]] = [:]
        for (processName, domainToIPs) in resolvedIPsByProcess {
            for (domain, addresses) in domainToIPs {
                for address in addresses {
                    inverted[processName, default: [:]][address, default: []].insert(domain)
                }
            }
        }
        return inverted
    }
}

private struct BrowserURLSample {
    var processName: String
    var activeDomain: String?
    var domains: Set<String>
}

private enum BrowserURLSampler {
    static func samples() -> [BrowserURLSample] {
        [chromeSample(), safariSample()].compactMap { $0 }
    }

    private static func chromeSample() -> BrowserURLSample? {
        let script = """
            if application "Google Chrome" is not running then return ""
            with timeout of 2 seconds
                tell application "Google Chrome"
                    set activeURL to ""
                    try
                        set activeURL to URL of active tab of front window
                    end try
                    set allURLs to {}
                    repeat with browserWindow in windows
                        repeat with browserTab in tabs of browserWindow
                            set end of allURLs to URL of browserTab
                        end repeat
                    end repeat
                    set AppleScript's text item delimiters to linefeed
                    return activeURL & linefeed & "--netwatch-tabs--" & linefeed & (allURLs as text)
                end tell
            end timeout
            """
        return sample(processName: "Chrome", script: script)
    }

    private static func safariSample() -> BrowserURLSample? {
        let script = """
            if application "Safari" is not running then return ""
            with timeout of 2 seconds
                tell application "Safari"
                    set activeURL to ""
                    try
                        set activeURL to URL of front document
                    end try
                    set allURLs to {}
                    repeat with browserWindow in windows
                        repeat with browserTab in tabs of browserWindow
                            set end of allURLs to URL of browserTab
                        end repeat
                    end repeat
                    set AppleScript's text item delimiters to linefeed
                    return activeURL & linefeed & "--netwatch-tabs--" & linefeed & (allURLs as text)
                end tell
            end timeout
            """
        return sample(processName: "Safari", script: script)
    }

    private static func sample(processName: String, script: String) -> BrowserURLSample? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = ["-e", script]

        let outputPipe = Pipe()
        process.standardOutput = outputPipe
        process.standardError = Pipe()

        do {
            try process.run()
        } catch {
            return nil
        }
        process.waitUntilExit()

        guard process.terminationStatus == 0 else {
            return nil
        }

        let output = String(
            data: outputPipe.fileHandleForReading.readDataToEndOfFile(),
            encoding: .utf8
        )?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard !output.isEmpty else {
            return nil
        }

        let parts = output.components(separatedBy: "\n--netwatch-tabs--\n")
        let activeDomain = parts.first.flatMap(domain(from:))
        let tabURLs = parts.dropFirst().joined(separator: "\n").split(whereSeparator: \.isNewline).map(String.init)
        var domains = Set(tabURLs.compactMap(domain(from:)))
        if let activeDomain {
            domains.insert(activeDomain)
        }

        guard !domains.isEmpty else {
            return nil
        }

        return BrowserURLSample(
            processName: processName,
            activeDomain: activeDomain,
            domains: domains
        )
    }

    private static func domain(from rawURL: String) -> String? {
        let trimmed = rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard
            let url = URL(string: trimmed),
            let host = url.host(percentEncoded: false),
            !host.isEmpty,
            host != "localhost"
        else {
            return nil
        }

        return DomainName.normalizedRegistrableDomain(from: host)
    }
}

private enum IPAddressResolver {
    static func resolve(domain: String) -> Set<String> {
        var hints = addrinfo(
            ai_flags: AI_ADDRCONFIG,
            ai_family: AF_UNSPEC,
            ai_socktype: SOCK_STREAM,
            ai_protocol: 0,
            ai_addrlen: 0,
            ai_canonname: nil,
            ai_addr: nil,
            ai_next: nil
        )
        var resultPointer: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(domain, nil, &hints, &resultPointer) == 0, let resultPointer else {
            return []
        }
        defer {
            freeaddrinfo(resultPointer)
        }

        var addresses: Set<String> = []
        var current: UnsafeMutablePointer<addrinfo>? = resultPointer
        while let info = current {
            if let address = stringAddress(from: info.pointee) {
                addresses.insert(address)
            }
            current = info.pointee.ai_next
        }
        return addresses
    }

    private static func stringAddress(from info: addrinfo) -> String? {
        var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let result = getnameinfo(
            info.ai_addr,
            info.ai_addrlen,
            &hostBuffer,
            socklen_t(hostBuffer.count),
            nil,
            0,
            NI_NUMERICHOST
        )
        guard result == 0 else {
            return nil
        }

        let endIndex = hostBuffer.firstIndex(of: 0) ?? hostBuffer.endIndex
        let hostBytes = hostBuffer[..<endIndex].map { UInt8(bitPattern: $0) }
        return String(decoding: hostBytes, as: UTF8.self).lowercased()
    }
}

private enum DomainName {
    static func normalizedRegistrableDomain(from host: String) -> String {
        let trimmed = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        let parts = trimmed.split(separator: ".").map(String.init)
        guard parts.count > 2 else {
            return trimmed
        }

        let suffix = parts.suffix(2).joined(separator: ".")
        let multipartSuffixes: Set<String> = [
            "co.uk",
            "com.au",
            "com.br",
            "com.ng",
            "co.jp",
            "com.cn"
        ]

        if multipartSuffixes.contains(suffix), parts.count > 3 {
            return parts.suffix(3).joined(separator: ".")
        }

        return suffix
    }
}

private struct DomainResolution {
    var domain: String
    var confidence: Int
    var source: DomainAttributionSource
}

enum StableHasher {
    static func hexDigest(_ value: String) -> String {
        var hash: UInt64 = 0xcbf29ce484222325
        for byte in value.utf8 {
            hash ^= UInt64(byte)
            hash &*= 0x100000001b3
        }
        return String(format: "%016llx", hash)
    }

    static func shortHexDigest(_ value: String) -> String {
        String(hexDigest(value).prefix(8))
    }
}
