//
//  Netwatch
//  Copyright (c) 2026 Precious O. All rights reserved.
//  Author: Precious O.
//  License: All rights reserved
//

import Foundation

final class UsageSampler {
    var database: UsageDatabase
    var counterReader: NetworkCounterReader
    var networkIdentityReader: NetworkIdentityReader
    var domainFlowReader: DomainFlowReader
    var domainSampleInterval: TimeInterval

    private var previousDomainFlows: [String: DomainFlowCounter] = [:]
    private var lastDomainSampleAt: Date?
    private var domainAttributionStatus = "Domain heuristic warming up"

    init(
        database: UsageDatabase,
        counterReader: NetworkCounterReader = NetworkCounterReader(),
        networkIdentityReader: NetworkIdentityReader = NetworkIdentityReader(),
        domainFlowReader: DomainFlowReader = DomainFlowReader(),
        domainSampleInterval: TimeInterval = 5
    ) {
        self.database = database
        self.counterReader = counterReader
        self.networkIdentityReader = networkIdentityReader
        self.domainFlowReader = domainFlowReader
        self.domainSampleInterval = domainSampleInterval
    }

    func sample(domainWindow: DomainUsageWindow = .hour) throws -> UsageDashboard {
        let counters = try counterReader.read()
        let previousState = try database.loadState()
        let timestamp = Date()
        let currentNetwork = networkIdentityReader.read(interfaceNames: counters.interfaceNames)

        let receivedDelta: UInt64
        let sentDelta: UInt64
        let interval: TimeInterval
        if let previousState,
           counters.receivedBytes >= previousState.receivedTotal,
           counters.sentBytes >= previousState.sentTotal {
            receivedDelta = counters.receivedBytes - previousState.receivedTotal
            sentDelta = counters.sentBytes - previousState.sentTotal
            interval = max(timestamp.timeIntervalSince(previousState.timestamp), 0.001)
        } else {
            receivedDelta = 0
            sentDelta = 0
            interval = 1
        }

        let sample = UsageSample(
            timestamp: timestamp,
            receivedDelta: receivedDelta,
            sentDelta: sentDelta,
            receivedTotal: counters.receivedBytes,
            sentTotal: counters.sentBytes,
            interval: interval
        )
        let state = UsageCounterState(
            timestamp: timestamp,
            receivedTotal: counters.receivedBytes,
            sentTotal: counters.sentBytes
        )

        try database.record(sample: sample, state: state)
        try database.record(networkDelta: NetworkUsageDelta(
            networkID: currentNetwork.networkID,
            displayName: currentNetwork.displayName,
            kind: currentNetwork.kind,
            interfaceName: currentNetwork.interfaceName,
            receivedDelta: receivedDelta,
            sentDelta: sentDelta,
            timestamp: timestamp
        ))
        sampleDomainsIfNeeded(at: timestamp)

        let domainSince = domainWindow.sinceDate(relativeTo: timestamp)
        return UsageDashboard(
            totals: try database.loadTotals(),
            latestSample: sample,
            interfaceNames: counters.interfaceNames,
            currentNetwork: currentNetwork,
            topNetworks: try database.loadTopNetworks(),
            databaseURL: database.url,
            topDomains: try database.loadTopDomains(since: domainSince),
            domainCoverage: try database.loadDomainCoverage(since: domainSince),
            domainAttributionStatus: domainAttributionStatus
        )
    }

    func loadDashboard(domainWindow: DomainUsageWindow = .hour) throws -> UsageDashboard {
        let timestamp = Date()
        let domainSince = domainWindow.sinceDate(relativeTo: timestamp)
        return UsageDashboard(
            totals: try database.loadTotals(),
            latestSample: nil,
            interfaceNames: [],
            currentNetwork: nil,
            topNetworks: try database.loadTopNetworks(),
            databaseURL: database.url,
            topDomains: try database.loadTopDomains(since: domainSince),
            domainCoverage: try database.loadDomainCoverage(since: domainSince),
            domainAttributionStatus: domainAttributionStatus
        )
    }

    private func sampleDomainsIfNeeded(at timestamp: Date) {
        if let lastDomainSampleAt,
           timestamp.timeIntervalSince(lastDomainSampleAt) < domainSampleInterval {
            return
        }

        do {
            var currentFlows: [String: DomainFlowCounter] = [:]
            for flow in try domainFlowReader.read() {
                currentFlows[flow.flowHash] = flow
            }
            let deltas = domainDeltas(from: currentFlows, at: timestamp)
            try database.record(domainDeltas: deltas)
            previousDomainFlows = currentFlows
            lastDomainSampleAt = timestamp

            if currentFlows.isEmpty {
                domainAttributionStatus = "No external domain flows"
            } else if deltas.isEmpty {
                domainAttributionStatus = "Domain heuristic baselining"
            } else {
                domainAttributionStatus = domainFlowReader.attributionReport.statusText(
                    sampleInterval: domainSampleInterval
                )
            }
        } catch {
            domainAttributionStatus = "Domain heuristic unavailable"
        }
    }

    private func domainDeltas(
        from currentFlows: [String: DomainFlowCounter],
        at timestamp: Date
    ) -> [DomainUsageDelta] {
        var groupedDeltas: [String: DomainUsageDelta] = [:]

        for (flowHash, currentFlow) in currentFlows {
            guard let previousFlow = previousDomainFlows[flowHash] else {
                continue
            }

            guard
                currentFlow.receivedTotal >= previousFlow.receivedTotal,
                currentFlow.sentTotal >= previousFlow.sentTotal
            else {
                continue
            }

            let receivedDelta = currentFlow.receivedTotal - previousFlow.receivedTotal
            let sentDelta = currentFlow.sentTotal - previousFlow.sentTotal
            guard receivedDelta > 0 || sentDelta > 0 else {
                continue
            }

            var delta = groupedDeltas[currentFlow.domainHash] ?? DomainUsageDelta(
                domain: currentFlow.domain,
                domainHash: currentFlow.domainHash,
                receivedDelta: 0,
                sentDelta: 0,
                confidence: currentFlow.confidence,
                timestamp: timestamp
            )
            delta.receivedDelta += receivedDelta
            delta.sentDelta += sentDelta
            delta.confidence = max(delta.confidence, currentFlow.confidence)
            groupedDeltas[currentFlow.domainHash] = delta
        }

        return Array(groupedDeltas.values)
    }
}
