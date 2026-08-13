//
//  Netwatch
//  Copyright (c) 2026 Precious O. All rights reserved.
//  Author: Precious O.
//  License: All rights reserved
//

import Foundation

struct NetworkCounters: Equatable {
    var receivedBytes: UInt64
    var sentBytes: UInt64
    var interfaceNames: [String]
}

struct UsageCounterState: Equatable {
    var timestamp: Date
    var receivedTotal: UInt64
    var sentTotal: UInt64
}

struct UsageSample: Equatable {
    var timestamp: Date
    var receivedDelta: UInt64
    var sentDelta: UInt64
    var receivedTotal: UInt64
    var sentTotal: UInt64
    var interval: TimeInterval

    var receivedBytesPerSecond: UInt64 {
        guard interval > 0 else {
            return 0
        }
        return UInt64(Double(receivedDelta) / interval)
    }

    var sentBytesPerSecond: UInt64 {
        guard interval > 0 else {
            return 0
        }
        return UInt64(Double(sentDelta) / interval)
    }
}

struct NetworkIdentity: Equatable {
    var networkID: String
    var displayName: String
    var kind: String
    var interfaceName: String
}

struct NetworkUsageDelta: Equatable {
    var networkID: String
    var displayName: String
    var kind: String
    var interfaceName: String
    var receivedDelta: UInt64
    var sentDelta: UInt64
    var timestamp: Date
}

struct NetworkUsageSummary: Equatable, Identifiable {
    var networkID: String
    var displayName: String
    var kind: String
    var interfaceName: String
    var received: UInt64
    var sent: UInt64
    var lastSeenAt: Date?

    var id: String {
        networkID
    }

    var combined: UInt64 {
        received + sent
    }

    var receivedText: String {
        ByteFormatter.string(fromByteCount: received)
    }

    var sentText: String {
        ByteFormatter.string(fromByteCount: sent)
    }

    var combinedText: String {
        ByteFormatter.string(fromByteCount: combined)
    }

    var subtitleText: String {
        "\(kind) - \(interfaceName)"
    }
}

struct DomainUsageDelta: Equatable {
    var domain: String
    var domainHash: String
    var receivedDelta: UInt64
    var sentDelta: UInt64
    var confidence: Int
    var timestamp: Date
}

struct DomainUsageSummary: Equatable, Identifiable {
    var domain: String
    var domainHash: String
    var received: UInt64
    var sent: UInt64
    var confidence: Int
    var lastSeenAt: Date?

    var id: String {
        domainHash
    }

    var combined: UInt64 {
        received + sent
    }

    var receivedText: String {
        ByteFormatter.string(fromByteCount: received)
    }

    var sentText: String {
        ByteFormatter.string(fromByteCount: sent)
    }

    var combinedText: String {
        ByteFormatter.string(fromByteCount: combined)
    }

    var isUnresolved: Bool {
        domain == "Unresolved traffic" || domain.hasSuffix(" unresolved")
    }

    var isBrowserHint: Bool {
        domain.hasPrefix("Chrome: ") || domain.hasPrefix("Safari: ") || domain.hasPrefix("Firefox: ")
    }

    var confidenceText: String {
        if isUnresolved {
            return "unresolved"
        }
        if isBrowserHint {
            switch confidence {
            case 65...:
                return "browser dns"
            case 50...:
                return "browser shared"
            default:
                return "active tab"
            }
        }

        switch confidence {
        case 75...:
            return "high"
        case 45...:
            return "medium"
        default:
            return "low"
        }
    }
}

struct DomainUsageCoverage: Equatable {
    var received: UInt64
    var sent: UInt64
    var destinationCount: Int

    var combined: UInt64 {
        received + sent
    }

    var combinedText: String {
        ByteFormatter.string(fromByteCount: combined)
    }

    var summaryText: String {
        guard destinationCount > 0 else {
            return "Nothing identified yet"
        }
        return "\(combinedText) identified"
    }

    var detailText: String {
        guard destinationCount > 0 else {
            return "Netwatch has not identified any destination traffic for this time range yet"
        }

        let destinationLabel = destinationCount == 1 ? "destination" : "destinations"
        return "\(destinationCount) \(destinationLabel) identified. Device totals can be higher because some traffic cannot be mapped to a destination."
    }

    static let empty = DomainUsageCoverage(received: 0, sent: 0, destinationCount: 0)
}

enum DomainUsageWindow: String, CaseIterable, Identifiable {
    case fifteenMinutes
    case hour
    case sixHours
    case day
    case week
    case all

    var id: String {
        rawValue
    }

    var label: String {
        switch self {
        case .fifteenMinutes:
            return "Last 15 min"
        case .hour:
            return "Last hour"
        case .sixHours:
            return "Last 6 hours"
        case .day:
            return "Last day"
        case .week:
            return "Last week"
        case .all:
            return "All time"
        }
    }

    func sinceDate(relativeTo date: Date) -> Date? {
        switch self {
        case .fifteenMinutes:
            return date.addingTimeInterval(-15 * 60)
        case .hour:
            return date.addingTimeInterval(-60 * 60)
        case .sixHours:
            return date.addingTimeInterval(-6 * 60 * 60)
        case .day:
            return date.addingTimeInterval(-24 * 60 * 60)
        case .week:
            return date.addingTimeInterval(-7 * 24 * 60 * 60)
        case .all:
            return nil
        }
    }
}

struct UsageTotals: Equatable {
    var received: UInt64
    var sent: UInt64
    var firstSampleAt: Date?
    var lastSampleAt: Date?
    var sampleCount: Int

    var combined: UInt64 {
        received + sent
    }

    static let empty = UsageTotals(
        received: 0,
        sent: 0,
        firstSampleAt: nil,
        lastSampleAt: nil,
        sampleCount: 0
    )
}

struct UsageDashboard: Equatable {
    var totals: UsageTotals
    var latestSample: UsageSample?
    var interfaceNames: [String]
    var currentNetwork: NetworkIdentity?
    var topNetworks: [NetworkUsageSummary]
    var databaseURL: URL
    var topDomains: [DomainUsageSummary]
    var domainCoverage: DomainUsageCoverage
    var domainAttributionStatus: String

    var receivedText: String {
        ByteFormatter.string(fromByteCount: totals.received)
    }

    var sentText: String {
        ByteFormatter.string(fromByteCount: totals.sent)
    }

    var combinedText: String {
        ByteFormatter.string(fromByteCount: totals.combined)
    }

    var lastSampleText: String {
        guard let latestSample else {
            return "Waiting for baseline"
        }

        let received = ByteFormatter.speedString(fromBytesPerSecond: latestSample.receivedBytesPerSecond)
        let sent = ByteFormatter.speedString(fromBytesPerSecond: latestSample.sentBytesPerSecond)
        return "\(received) down, \(sent) up"
    }

    var receivedRateText: String {
        guard let latestSample else {
            return "0 B/s"
        }
        return ByteFormatter.speedString(fromBytesPerSecond: latestSample.receivedBytesPerSecond)
    }

    var sentRateText: String {
        guard let latestSample else {
            return "0 B/s"
        }
        return ByteFormatter.speedString(fromBytesPerSecond: latestSample.sentBytesPerSecond)
    }

    var sampleCountText: String {
        DurationFormatter.compactMinutes(totals.sampleCount)
    }

    var storedDurationCaption: String {
        "stored \(sampleCountText)"
    }

    var networkText: String {
        if let currentNetwork {
            return currentNetwork.displayName
        }
        if interfaceNames.isEmpty {
            return "No network detected"
        }
        return "Active"
    }

    var networkDetailsText: String {
        if interfaceNames.isEmpty {
            return "No network adapters are currently being tracked"
        }
        return interfaceNames.joined(separator: ", ")
    }

    var networksText: String {
        if topNetworks.isEmpty {
            return "No history yet"
        }

        let networkLabel = topNetworks.count == 1 ? "network" : "networks"
        return "\(topNetworks.count) \(networkLabel)"
    }

    var databasePath: String {
        databaseURL.path(percentEncoded: false)
    }

    var domainsText: String {
        if domainCoverage.destinationCount == 0 {
            return domainAttributionStatus
        }
        return domainCoverage.summaryText
    }

    var domainsDetailsText: String {
        if domainCoverage.destinationCount == 0 {
            return domainAttributionStatus
        }
        return "\(domainCoverage.detailText) Total stored device traffic: \(combinedText)."
    }

    var domainCoverageText: String {
        if domainCoverage.destinationCount == 0 {
            return "No destination traffic identified yet"
        }
        return "Identified \(domainCoverage.combinedText) of \(combinedText) total"
    }
}

enum ByteFormatter {
    static func string(fromByteCount byteCount: UInt64) -> String {
        let formatter = ByteCountFormatter()
        formatter.allowedUnits = [.useBytes, .useKB, .useMB, .useGB, .useTB]
        formatter.countStyle = .binary
        formatter.includesActualByteCount = false
        return formatter.string(fromByteCount: Int64(clamping: byteCount))
    }

    static func speedString(fromBytesPerSecond bytesPerSecond: UInt64) -> String {
        "\(string(fromByteCount: bytesPerSecond))/s"
    }
}

enum DurationFormatter {
    static func compactMinutes(_ minuteCount: Int) -> String {
        guard minuteCount > 0 else {
            return "0min"
        }

        let days = minuteCount / 1_440
        let hours = (minuteCount % 1_440) / 60
        let minutes = minuteCount % 60

        if days > 0 {
            if hours > 0 {
                return "\(days) \(unit("day", count: days)) \(hourText(hours))"
            }
            return "\(days) \(unit("day", count: days))"
        }

        if hours > 0 {
            if minutes > 0 {
                return "\(hourText(hours)) \(minutes)min"
            }
            return hourText(hours)
        }

        return "\(minutes)min"
    }

    private static func unit(_ singular: String, count: Int) -> String {
        count == 1 ? singular : "\(singular)s"
    }

    private static func hourText(_ hours: Int) -> String {
        hours == 1 ? "1hr" : "\(hours)hrs"
    }
}
