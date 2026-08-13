//
//  Netwatch
//  Copyright (c) 2026 Precious O. All rights reserved.
//  Author: Precious O.
//  License: All rights reserved
//

import Darwin
import CoreWLAN
import Foundation

enum NetworkCounterReaderError: Error, LocalizedError {
    case sysctlSizeFailed(errno: Int32)
    case sysctlReadFailed(errno: Int32)

    var errorDescription: String? {
        switch self {
        case .sysctlSizeFailed(let code):
            return "Unable to size network interface counters: \(String(cString: strerror(code)))"
        case .sysctlReadFailed(let code):
            return "Unable to read network interface counters: \(String(cString: strerror(code)))"
        }
    }
}

struct NetworkCounterReader {
    static let defaultExcludedPrefixes = [
        "lo",
        "utun",
        "awdl",
        "llw",
        "bridge",
        "gif",
        "stf",
        "anpi",
        "p2p",
        "ipsec",
        "vmnet",
        "vboxnet",
        "docker",
        "tap",
        "tun"
    ]

    var excludedPrefixes = Self.defaultExcludedPrefixes

    func read() throws -> NetworkCounters {
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0]
        var length = 0

        guard sysctl(&mib, u_int(mib.count), nil, &length, nil, 0) == 0 else {
            throw NetworkCounterReaderError.sysctlSizeFailed(errno: errno)
        }

        var buffer = [UInt8](repeating: 0, count: length)
        guard sysctl(&mib, u_int(mib.count), &buffer, &length, nil, 0) == 0 else {
            throw NetworkCounterReaderError.sysctlReadFailed(errno: errno)
        }

        var received: UInt64 = 0
        var sent: UInt64 = 0
        var interfaceNames = Set<String>()
        var offset = 0

        while offset < length {
            let message: if_msghdr2 = buffer.withUnsafeBytes { rawBuffer in
                rawBuffer.baseAddress!
                    .advanced(by: offset)
                    .assumingMemoryBound(to: if_msghdr2.self)
                    .pointee
            }

            if Int32(message.ifm_type) == RTM_IFINFO2,
               let name = interfaceName(for: UInt32(message.ifm_index)),
               !shouldExclude(name) {
                received += message.ifm_data.ifi_ibytes
                sent += message.ifm_data.ifi_obytes
                interfaceNames.insert(name)
            }

            offset += Int(message.ifm_msglen)
        }

        return NetworkCounters(
            receivedBytes: received,
            sentBytes: sent,
            interfaceNames: interfaceNames.sorted()
        )
    }

    private func shouldExclude(_ name: String) -> Bool {
        let lowercasedName = name.lowercased()
        return excludedPrefixes.contains { lowercasedName.hasPrefix($0) }
    }

    private func interfaceName(for index: UInt32) -> String? {
        var nameBuffer = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
        guard if_indextoname(index, &nameBuffer) != nil else {
            return nil
        }

        let endIndex = nameBuffer.firstIndex(of: 0) ?? nameBuffer.endIndex
        let bytes = nameBuffer[..<endIndex].map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }
}

final class NetworkIdentityReader {
    private var cachedIdentity: NetworkIdentity?
    private var cacheExpiresAt = Date.distantPast

    func read(interfaceNames: [String]) -> NetworkIdentity {
        let now = Date()
        if now < cacheExpiresAt, let cachedIdentity {
            return cachedIdentity
        }

        let identity = wifiNetworkIdentity()
            ?? ipconfigNetworkIdentity(interfaceNames: interfaceNames)
            ?? activeNetworkIdentity(interfaceNames: interfaceNames)

        cachedIdentity = identity
        cacheExpiresAt = now.addingTimeInterval(15)
        return identity
    }

    private func activeNetworkIdentity(interfaceNames: [String]) -> NetworkIdentity {
        let primaryInterface = interfaceNames.first ?? "network"
        return NetworkIdentity(
            networkID: StableHasher.hexDigest("active|\(interfaceNames.joined(separator: ","))"),
            displayName: "Active network",
            kind: "Network",
            interfaceName: primaryInterface
        )
    }

    private func wifiNetworkIdentity() -> NetworkIdentity? {
        guard let interface = CWWiFiClient.shared().interface() else {
            return nil
        }

        let interfaceName = interface.interfaceName ?? "wifi"
        guard let ssid = interface.ssid(), !ssid.isEmpty else {
            return nil
        }

        let bssid = interface.bssid()?.lowercased() ?? ssid.lowercased()
        return NetworkIdentity(
            networkID: StableHasher.hexDigest("wifi|\(ssid.lowercased())|\(bssid)"),
            displayName: ssid,
            kind: "Wi-Fi",
            interfaceName: interfaceName
        )
    }

    private func ipconfigNetworkIdentity(interfaceNames: [String]) -> NetworkIdentity? {
        for interfaceName in interfaceNames {
            guard let summary = ipconfigSummary(interfaceName: interfaceName),
                  summary["InterfaceType"] == "WiFi",
                  let ssid = summary["SSID"],
                  !ssid.isEmpty else {
                continue
            }

            let networkID = summary["NetworkID"] ?? summary["BSSID"] ?? ssid
            return NetworkIdentity(
                networkID: StableHasher.hexDigest("wifi-summary|\(networkID.lowercased())"),
                displayName: ssid,
                kind: "Wi-Fi",
                interfaceName: interfaceName
            )
        }

        return nil
    }

    private func ipconfigSummary(interfaceName: String) -> [String: String]? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/sbin/ipconfig")
        process.arguments = ["getsummary", interfaceName]

        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = Pipe()

        do {
            try process.run()
            process.waitUntilExit()
        } catch {
            return nil
        }

        guard process.terminationStatus == 0 else {
            return nil
        }

        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        guard let output = String(data: data, encoding: .utf8) else {
            return nil
        }

        return dictionary(from: output)
    }

    private func dictionary(from ipconfigOutput: String) -> [String: String] {
        var values: [String: String] = [:]

        for line in ipconfigOutput.split(separator: "\n") {
            let parts = line.split(separator: ":", maxSplits: 1)
            guard parts.count == 2 else {
                continue
            }

            let key = parts[0].trimmingCharacters(in: .whitespaces)
            let value = parts[1].trimmingCharacters(in: .whitespaces)
            if !key.isEmpty, !value.isEmpty, !value.hasPrefix("<") {
                values[key] = value
            }
        }

        return values
    }
}
