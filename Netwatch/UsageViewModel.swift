//
//  Netwatch
//  Copyright (c) 2026 Precious O. All rights reserved.
//  Author: Precious O.
//  License: All rights reserved
//

import Combine
import Foundation

@MainActor
final class UsageViewModel: ObservableObject {
    @Published private(set) var dashboard: UsageDashboard
    @Published private(set) var statusText = "Starting collector..."
    @Published private(set) var isHealthy = true
    @Published var domainWindow: DomainUsageWindow = .hour {
        didSet {
            guard oldValue != domainWindow else {
                return
            }
            sampleNow()
        }
    }

    private let sampler: UsageSampler?
    private var samplingTask: Task<Void, Never>?

    init() {
        do {
            let database = try UsageDatabase()
            let sampler = UsageSampler(database: database)
            let dashboard = try sampler.loadDashboard(domainWindow: .hour)
            self.sampler = sampler
            self.dashboard = dashboard
            self.statusText = "Live, storing minute totals"
        } catch {
            self.sampler = nil
            self.dashboard = UsageDashboard(
                totals: .empty,
                latestSample: nil,
                interfaceNames: [],
                currentNetwork: nil,
                topNetworks: [],
                databaseURL: UsageDatabase.defaultDatabaseURL(),
                topDomains: [],
                domainCoverage: .empty,
                domainAttributionStatus: "Domain heuristic unavailable"
            )
            self.statusText = error.localizedDescription
            self.isHealthy = false
        }
    }

    func startSampling() {
        guard samplingTask == nil else {
            return
        }

        sampleNow()

        samplingTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: .seconds(1))
                } catch {
                    return
                }

                self?.sampleNow()
            }
        }
    }

    func stopSampling() {
        samplingTask?.cancel()
        samplingTask = nil
    }

    func sampleNow() {
        guard let sampler else {
            return
        }

        do {
            dashboard = try sampler.sample(domainWindow: domainWindow)
            statusText = "Last updated \(Date().formatted(date: .omitted, time: .standard))"
            isHealthy = true
        } catch {
            statusText = error.localizedDescription
            isHealthy = false
        }
    }
}
