//
//  Netwatch
//  Copyright (c) 2026 Precious O. All rights reserved.
//  Author: Precious O.
//  License: All rights reserved
//

import SwiftUI

@main
struct NetwatchApp: App {
    @StateObject private var viewModel = UsageViewModel()

    var body: some Scene {
        Window("Netwatch", id: "main") {
            ContentView(viewModel: viewModel)
                .frame(
                    minWidth: 460,
                    idealWidth: 460,
                    maxWidth: 460,
                    minHeight: 320,
                    idealHeight: 320,
                    maxHeight: 720
                )
        }
        .defaultSize(width: 460, height: 320)
        .windowResizability(.contentSize)

        MenuBarExtra("Netwatch", systemImage: "antenna.radiowaves.left.and.right") {
            MenuBarDashboardView(viewModel: viewModel)
        }
        .menuBarExtraStyle(.window)
    }
}

private struct MenuBarDashboardView: View {
    @ObservedObject var viewModel: UsageViewModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Button {
                    openWindow(id: "main")
                    NSApp.activate(ignoringOtherApps: true)
                } label: {
                    Label("Open App", systemImage: "antenna.radiowaves.left.and.right")
                        .font(.callout.weight(.semibold))
                }
                .buttonStyle(.bordered)
                .controlSize(.regular)

                Spacer()

                Label(
                    viewModel.isHealthy ? "Live" : "Issue",
                    systemImage: viewModel.isHealthy ? "checkmark.circle.fill" : "exclamationmark.triangle.fill"
                )
                .font(.caption.weight(.semibold))
                .foregroundStyle(viewModel.isHealthy ? Color.green : Color.red)
            }

            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 10) {
                    MenuBarMetricView(
                        title: "Down",
                        value: viewModel.dashboard.receivedRateText,
                        detail: "current rate",
                        systemImage: "arrow.down.circle.fill"
                    )
                    MenuBarMetricView(
                        title: "Up",
                        value: viewModel.dashboard.sentRateText,
                        detail: "current rate",
                        systemImage: "arrow.up.circle.fill"
                    )
                }

                HStack(spacing: 10) {
                    MenuBarMetricView(
                        title: "Downloaded",
                        value: viewModel.dashboard.receivedText,
                        detail: viewModel.dashboard.storedDurationCaption,
                        systemImage: "tray.and.arrow.down.fill"
                    )
                    MenuBarMetricView(
                        title: "Uploaded",
                        value: viewModel.dashboard.sentText,
                        detail: viewModel.dashboard.storedDurationCaption,
                        systemImage: "tray.and.arrow.up.fill"
                    )
                }
            }

            Divider()

            VStack(alignment: .leading, spacing: 8) {
                popupRow("Stored", viewModel.dashboard.sampleCountText, systemImage: "clock")
                popupRow(
                    "Destinations",
                    viewModel.dashboard.domainsText,
                    systemImage: "point.3.connected.trianglepath.dotted",
                    help: viewModel.dashboard.domainsDetailsText
                )
                popupRow(
                    "Network",
                    viewModel.dashboard.networkText,
                    systemImage: "network",
                    help: viewModel.dashboard.networkDetailsText
                )
            }

            if !viewModel.dashboard.topDomains.isEmpty {
                Divider()

                VStack(alignment: .leading, spacing: 8) {
                    HStack(alignment: .firstTextBaseline) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Top Destinations")
                                .font(.headline)
                            Text(viewModel.dashboard.domainCoverageText)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                        Spacer()
                        Picker("Destination Window", selection: $viewModel.domainWindow) {
                            ForEach(DomainUsageWindow.allCases) { option in
                                Text(option.label).tag(option)
                            }
                        }
                        .labelsHidden()
                        .pickerStyle(.menu)
                        .controlSize(.small)
                        .frame(width: 130)
                    }

                    ForEach(viewModel.dashboard.topDomains.prefix(4)) { domain in
                        HStack(spacing: 8) {
                            Circle()
                                .fill(domain.isUnresolved ? Color.secondary : Color.accentColor)
                                .frame(width: 6, height: 6)
                            Text(domain.domain)
                                .font(.callout)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Spacer()
                            Text(domain.combinedText)
                                .font(.callout.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }

            Text(viewModel.statusText)
                .font(.caption)
                .foregroundStyle(viewModel.isHealthy ? Color.secondary : Color.red)
                .lineLimit(1)
        }
        .padding(14)
        .frame(width: 360)
        .background(Color(nsColor: .windowBackgroundColor))
        .onAppear {
            viewModel.startSampling()
        }
    }

    private func popupRow(
        _ title: String,
        _ value: String,
        systemImage: String,
        help: String? = nil
    ) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: systemImage)
                .font(.callout)
                .foregroundStyle(.secondary)
                .frame(width: 18)
            Text(title)
                .font(.callout)
                .foregroundStyle(.secondary)
                .frame(width: 84, alignment: .leading)
            Text(value)
                .font(.callout.monospacedDigit())
                .lineLimit(1)
                .truncationMode(.middle)
        }
        .help(help ?? value)
    }
}

private struct MenuBarMetricView: View {
    let title: String
    let value: String
    let detail: String
    let systemImage: String

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: systemImage)
                .font(.callout.weight(.semibold))
                .foregroundStyle(Color.accentColor)
                .frame(width: 18)

            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                Text(value)
                    .font(.callout.weight(.semibold).monospacedDigit())
                    .lineLimit(1)
                    .minimumScaleFactor(0.75)
                Text(detail)
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(.tertiary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.75)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(9)
        .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
    }
}
