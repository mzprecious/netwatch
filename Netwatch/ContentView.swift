//
//  Netwatch
//  Copyright (c) 2026 Precious O. All rights reserved.
//  Author: Precious O.
//  License: All rights reserved
//

import SwiftUI

struct ContentView: View {
    @ObservedObject var viewModel: UsageViewModel
    @State private var isShowingNetworks = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                header

                HStack(spacing: 12) {
                    UsageStatView(
                        title: "Down Now",
                        value: viewModel.dashboard.receivedRateText,
                        detail: "current rate",
                        systemImage: "arrow.down.circle.fill"
                    )
                    UsageStatView(
                        title: "Up Now",
                        value: viewModel.dashboard.sentRateText,
                        detail: "current rate",
                        systemImage: "arrow.up.circle.fill"
                    )
                }

                HStack(spacing: 12) {
                    UsageStatView(
                        title: "Downloaded",
                        value: viewModel.dashboard.receivedText,
                        detail: viewModel.dashboard.storedDurationCaption,
                        systemImage: "tray.and.arrow.down.fill"
                    )
                    UsageStatView(
                        title: "Uploaded",
                        value: viewModel.dashboard.sentText,
                        detail: viewModel.dashboard.storedDurationCaption,
                        systemImage: "tray.and.arrow.up.fill"
                    )
                }

                VStack(alignment: .leading, spacing: 8) {
                    row(title: "Stored", value: viewModel.dashboard.sampleCountText)
                    row(
                        title: "Domains",
                        value: viewModel.dashboard.domainsText,
                        help: viewModel.dashboard.domainsDetailsText
                    )
                    row(
                        title: "Network",
                        value: viewModel.dashboard.networkText,
                        help: viewModel.dashboard.networkDetailsText
                    )
                    networkHistoryRow
                }

                if isShowingNetworks {
                    NetworkUsageListView(networks: viewModel.dashboard.topNetworks)
                }

                DomainUsageListView(
                    domains: viewModel.dashboard.topDomains,
                    coverageText: viewModel.dashboard.domainCoverageText,
                    window: $viewModel.domainWindow
                )
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .topLeading)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .onAppear {
            viewModel.startSampling()
        }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Netwatch")
                .font(.title.weight(.semibold))
            Text(viewModel.statusText)
                .font(.callout)
                .foregroundStyle(viewModel.isHealthy ? Color.secondary : Color.red)
        }
    }

    private var networkHistoryRow: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text("History")
                .font(.callout.weight(.medium))
                .foregroundStyle(.secondary)
                .frame(width: 72, alignment: .leading)
            Text(viewModel.dashboard.networksText)
                .font(.callout.monospacedDigit())
                .lineLimit(1)
                .truncationMode(.middle)
            Spacer(minLength: 8)
            Button {
                isShowingNetworks.toggle()
            } label: {
                Label(
                    isShowingNetworks ? "Hide" : "Show",
                    systemImage: isShowingNetworks ? "chevron.up" : "clock.arrow.circlepath"
                )
            }
            .controlSize(.small)
            .help(isShowingNetworks ? "Hide network history" : "Show network history")
        }
    }

    private func row(title: String, value: String, help: String? = nil) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(title)
                .font(.callout.weight(.medium))
                .foregroundStyle(.secondary)
                .frame(width: 72, alignment: .leading)
            Text(value)
                .font(.callout.monospacedDigit())
                .textSelection(.enabled)
                .lineLimit(1)
                .truncationMode(.middle)
        }
        .help(help ?? value)
    }
}

private struct NetworkUsageListView: View {
    let networks: [NetworkUsageSummary]

    private var largestByteCount: UInt64 {
        networks.map(\.combined).max() ?? 0
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Network History")
                        .font(.headline)
                    Text("All stored usage by connected network")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }

            if networks.isEmpty {
                Text("No network history yet")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, 8)
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(networks) { network in
                        NetworkUsageRowView(
                            network: network,
                            fillFraction: fillFraction(for: network)
                        )
                    }
                }
            }
        }
        .padding(.top, 2)
    }

    private func fillFraction(for network: NetworkUsageSummary) -> Double {
        guard largestByteCount > 0 else {
            return 0
        }
        return Double(network.combined) / Double(largestByteCount)
    }
}

private struct NetworkUsageRowView: View {
    let network: NetworkUsageSummary
    let fillFraction: Double

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Image(systemName: network.kind == "Wi-Fi" ? "wifi" : "network")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Color.accentColor)
                    .frame(width: 16)

                VStack(alignment: .leading, spacing: 1) {
                    Text(network.displayName)
                        .font(.callout.weight(.medium))
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                    Text(network.subtitleText)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }

                Spacer(minLength: 8)

                Text(network.combinedText)
                    .font(.callout.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            GeometryReader { proxy in
                ZStack(alignment: .leading) {
                    RoundedRectangle(cornerRadius: 3)
                        .fill(.quaternary.opacity(0.55))
                    RoundedRectangle(cornerRadius: 3)
                        .fill(Color.accentColor.opacity(0.72))
                        .frame(width: max(3, proxy.size.width * fillFraction))
                }
            }
            .frame(height: 6)

            HStack(spacing: 8) {
                Text("\(network.receivedText) down")
                Text("\(network.sentText) up")
            }
            .font(.caption.monospacedDigit())
            .foregroundStyle(.secondary)
        }
        .padding(.vertical, 4)
    }
}

private struct DomainUsageListView: View {
    let domains: [DomainUsageSummary]
    let coverageText: String
    @Binding var window: DomainUsageWindow

    private var largestByteCount: UInt64 {
        domains.map(\.combined).max() ?? 0
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Top Destinations")
                        .font(.headline)
                    Text(coverageText)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Spacer()
                Picker("Destination Window", selection: $window) {
                    ForEach(DomainUsageWindow.allCases) { option in
                        Text(option.label).tag(option)
                    }
                }
                .labelsHidden()
                .pickerStyle(.menu)
                .controlSize(.small)
                .frame(width: 132)
            }

            if domains.isEmpty {
                Text("Waiting for domain flow deltas")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, 8)
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(domains) { domain in
                        DomainUsageRowView(
                            domain: domain,
                            fillFraction: fillFraction(for: domain)
                        )
                    }
                }
            }
        }
        .padding(.top, 2)
    }

    private func fillFraction(for domain: DomainUsageSummary) -> Double {
        guard largestByteCount > 0 else {
            return 0
        }
        return Double(domain.combined) / Double(largestByteCount)
    }
}

private struct DomainUsageRowView: View {
    let domain: DomainUsageSummary
    let fillFraction: Double

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(domain.domain)
                    .font(.callout.weight(.medium))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)

                Text(domain.confidenceText)
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)

                Spacer(minLength: 8)

                Text(domain.combinedText)
                    .font(.callout.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            GeometryReader { proxy in
                ZStack(alignment: .leading) {
                    RoundedRectangle(cornerRadius: 3)
                        .fill(.quaternary.opacity(0.55))
                    RoundedRectangle(cornerRadius: 3)
                        .fill(Color.accentColor.opacity(0.72))
                        .frame(width: max(3, proxy.size.width * fillFraction))
                }
            }
            .frame(height: 6)

            HStack(spacing: 8) {
                Text("\(domain.receivedText) down")
                Text("\(domain.sentText) up")
            }
            .font(.caption.monospacedDigit())
            .foregroundStyle(.secondary)
        }
        .padding(.vertical, 4)
    }
}

private struct UsageStatView: View {
    let title: String
    let value: String
    let detail: String
    let systemImage: String

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 5) {
                Text(title)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                Text(value)
                    .font(.title3.weight(.semibold).monospacedDigit())
                    .minimumScaleFactor(0.8)
                    .lineLimit(1)
                Text(detail)
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(.tertiary)
                    .lineLimit(1)
            }

            Spacer(minLength: 8)

            Image(systemName: systemImage)
                .font(.system(size: 28, weight: .semibold))
                .foregroundStyle(Color.accentColor)
                .frame(width: 34, height: 34)
                .accessibilityHidden(true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 8))
    }
}

#Preview {
    ContentView(viewModel: UsageViewModel())
        .frame(width: 460, height: 320)
}
