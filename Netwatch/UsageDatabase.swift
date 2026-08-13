//
//  Netwatch
//  Copyright (c) 2026 Precious O. All rights reserved.
//  Author: Precious O.
//  License: All rights reserved
//

import Foundation
import SQLite3

enum UsageDatabaseError: Error, LocalizedError {
    case openFailed(String)
    case executeFailed(String)
    case prepareFailed(String)
    case stepFailed(String)
    case bindFailed(String)
    case invalidUnsignedInteger(UInt64)

    var errorDescription: String? {
        switch self {
        case .openFailed(let message):
            return "Unable to open usage database: \(message)"
        case .executeFailed(let message):
            return "Unable to execute database statement: \(message)"
        case .prepareFailed(let message):
            return "Unable to prepare database statement: \(message)"
        case .stepFailed(let message):
            return "Unable to step database statement: \(message)"
        case .bindFailed(let message):
            return "Unable to bind database value: \(message)"
        case .invalidUnsignedInteger(let value):
            return "Value is too large to persist in SQLite INTEGER: \(value)"
        }
    }
}

final class UsageDatabase {
    let url: URL

    private var db: OpaquePointer?

    init(url: URL = UsageDatabase.defaultDatabaseURL()) throws {
        self.url = url

        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )

        let flags = SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX
        guard sqlite3_open_v2(url.path(percentEncoded: false), &db, flags, nil) == SQLITE_OK else {
            throw UsageDatabaseError.openFailed(Self.lastErrorMessage(db))
        }

        try configure()
        try migrate()
    }

    deinit {
        sqlite3_close(db)
    }

    static func defaultDatabaseURL() -> URL {
        do {
            let applicationSupport = try FileManager.default.url(
                for: .applicationSupportDirectory,
                in: .userDomainMask,
                appropriateFor: nil,
                create: true
            )
            return applicationSupport
                .appending(path: "Netwatch", directoryHint: .isDirectory)
                .appending(path: "usage.sqlite", directoryHint: .notDirectory)
        } catch {
            return FileManager.default.homeDirectoryForCurrentUser
                .appending(path: "Library/Application Support/Netwatch", directoryHint: .isDirectory)
                .appending(path: "usage.sqlite", directoryHint: .notDirectory)
        }
    }

    func loadState() throws -> UsageCounterState? {
        let rows = try stateValues(for: ["last_ts", "last_rx_total", "last_tx_total"])
        guard
            let timestampRaw = rows["last_ts"],
            let receivedRaw = rows["last_rx_total"],
            let sentRaw = rows["last_tx_total"],
            let timestamp = TimeInterval(timestampRaw),
            let received = UInt64(receivedRaw),
            let sent = UInt64(sentRaw)
        else {
            return nil
        }

        return UsageCounterState(
            timestamp: Date(timeIntervalSince1970: timestamp),
            receivedTotal: received,
            sentTotal: sent
        )
    }

    func loadTotals() throws -> UsageTotals {
        let sql = """
            SELECT
                COALESCE(SUM(rx_bytes), 0),
                COALESCE(SUM(tx_bytes), 0),
                MIN(minute_start),
                MAX(minute_start),
                COUNT(*)
            FROM usage_minutes
            """

        return try withPreparedStatement(sql) { statement in
            guard sqlite3_step(statement) == SQLITE_ROW else {
                throw UsageDatabaseError.stepFailed(lastErrorMessage())
            }

            let firstTimestamp = sqlite3_column_type(statement, 2) == SQLITE_NULL
                ? nil
                : Date(timeIntervalSince1970: TimeInterval(sqlite3_column_int64(statement, 2)))
            let lastTimestamp = sqlite3_column_type(statement, 3) == SQLITE_NULL
                ? nil
                : Date(timeIntervalSince1970: TimeInterval(sqlite3_column_int64(statement, 3)))

            return UsageTotals(
                received: UInt64(sqlite3_column_int64(statement, 0)),
                sent: UInt64(sqlite3_column_int64(statement, 1)),
                firstSampleAt: firstTimestamp,
                lastSampleAt: lastTimestamp,
                sampleCount: Int(sqlite3_column_int64(statement, 4))
            )
        }
    }

    func loadTopDomains(limit: Int = 6, since: Date? = nil) throws -> [DomainUsageSummary] {
        let sinceClause = since == nil ? "" : "WHERE minute_start >= ?"
        let sql = """
            SELECT
                display_domain,
                display_hash,
                COALESCE(SUM(rx_bytes), 0),
                COALESCE(SUM(tx_bytes), 0),
                MAX(confidence),
                MAX(minute_start)
            FROM (
                SELECT
                    CASE
                        WHEN domain LIKE 'unknown #%'
                        THEN 'Unresolved traffic'
                        ELSE domain
                    END AS display_domain,
                    CASE
                        WHEN domain LIKE 'unknown #%'
                        THEN 'legacy-unresolved'
                        ELSE domain_hash
                    END AS display_hash,
                    minute_start,
                    rx_bytes,
                    tx_bytes,
                    confidence
                FROM domain_usage_minutes
                \(sinceClause)
            )
            GROUP BY display_hash, display_domain
            ORDER BY COALESCE(SUM(rx_bytes), 0) + COALESCE(SUM(tx_bytes), 0) DESC
            LIMIT ?
            """

        return try withPreparedStatement(sql) { statement in
            var bindIndex: Int32 = 1
            if let since {
                try bind(Int64(since.timeIntervalSince1970), to: bindIndex, in: statement)
                bindIndex += 1
            }
            try bind(Int64(limit), to: bindIndex, in: statement)

            var summaries: [DomainUsageSummary] = []
            while true {
                let result = sqlite3_step(statement)
                if result == SQLITE_DONE {
                    return summaries
                }
                guard result == SQLITE_ROW else {
                    throw UsageDatabaseError.stepFailed(lastErrorMessage())
                }

                guard
                    let domainPointer = sqlite3_column_text(statement, 0),
                    let domainHashPointer = sqlite3_column_text(statement, 1)
                else {
                    continue
                }

                let lastSeen = sqlite3_column_type(statement, 5) == SQLITE_NULL
                    ? nil
                    : Date(timeIntervalSince1970: TimeInterval(sqlite3_column_int64(statement, 5)))

                summaries.append(DomainUsageSummary(
                    domain: String(cString: domainPointer),
                    domainHash: String(cString: domainHashPointer),
                    received: UInt64(sqlite3_column_int64(statement, 2)),
                    sent: UInt64(sqlite3_column_int64(statement, 3)),
                    confidence: Int(sqlite3_column_int64(statement, 4)),
                    lastSeenAt: lastSeen
                ))
            }
        }
    }

    func loadDomainCoverage(since: Date? = nil) throws -> DomainUsageCoverage {
        let sinceClause = since == nil ? "" : "WHERE minute_start >= ?"
        let sql = """
            SELECT
                COUNT(*),
                COALESCE(SUM(group_rx_bytes), 0),
                COALESCE(SUM(group_tx_bytes), 0)
            FROM (
                SELECT
                    display_domain,
                    display_hash,
                    COALESCE(SUM(rx_bytes), 0) AS group_rx_bytes,
                    COALESCE(SUM(tx_bytes), 0) AS group_tx_bytes
                FROM (
                    SELECT
                        CASE
                            WHEN domain LIKE 'unknown #%'
                            THEN 'Unresolved traffic'
                            ELSE domain
                        END AS display_domain,
                        CASE
                            WHEN domain LIKE 'unknown #%'
                            THEN 'legacy-unresolved'
                            ELSE domain_hash
                        END AS display_hash,
                        rx_bytes,
                        tx_bytes
                    FROM domain_usage_minutes
                    \(sinceClause)
                )
                GROUP BY display_hash, display_domain
            )
            """

        return try withPreparedStatement(sql) { statement in
            if let since {
                try bind(Int64(since.timeIntervalSince1970), to: 1, in: statement)
            }

            guard sqlite3_step(statement) == SQLITE_ROW else {
                throw UsageDatabaseError.stepFailed(lastErrorMessage())
            }

            return DomainUsageCoverage(
                received: UInt64(sqlite3_column_int64(statement, 1)),
                sent: UInt64(sqlite3_column_int64(statement, 2)),
                destinationCount: Int(sqlite3_column_int64(statement, 0))
            )
        }
    }

    func loadTopNetworks(limit: Int = 8) throws -> [NetworkUsageSummary] {
        let sql = """
            SELECT
                network_id,
                display_name,
                kind,
                interface_name,
                COALESCE(SUM(rx_bytes), 0),
                COALESCE(SUM(tx_bytes), 0),
                MAX(minute_start)
            FROM network_usage_minutes
            GROUP BY network_id, display_name, kind, interface_name
            ORDER BY COALESCE(SUM(rx_bytes), 0) + COALESCE(SUM(tx_bytes), 0) DESC
            LIMIT ?
            """

        return try withPreparedStatement(sql) { statement in
            try bind(Int64(limit), to: 1, in: statement)

            var summaries: [NetworkUsageSummary] = []
            while true {
                let result = sqlite3_step(statement)
                if result == SQLITE_DONE {
                    return summaries
                }
                guard result == SQLITE_ROW else {
                    throw UsageDatabaseError.stepFailed(lastErrorMessage())
                }

                guard
                    let networkIDPointer = sqlite3_column_text(statement, 0),
                    let displayNamePointer = sqlite3_column_text(statement, 1),
                    let kindPointer = sqlite3_column_text(statement, 2),
                    let interfaceNamePointer = sqlite3_column_text(statement, 3)
                else {
                    continue
                }

                let lastSeen = sqlite3_column_type(statement, 6) == SQLITE_NULL
                    ? nil
                    : Date(timeIntervalSince1970: TimeInterval(sqlite3_column_int64(statement, 6)))

                summaries.append(NetworkUsageSummary(
                    networkID: String(cString: networkIDPointer),
                    displayName: String(cString: displayNamePointer),
                    kind: String(cString: kindPointer),
                    interfaceName: String(cString: interfaceNamePointer),
                    received: UInt64(sqlite3_column_int64(statement, 4)),
                    sent: UInt64(sqlite3_column_int64(statement, 5)),
                    lastSeenAt: lastSeen
                ))
            }
        }
    }

    func record(sample: UsageSample, state: UsageCounterState) throws {
        try execute("BEGIN IMMEDIATE TRANSACTION;")

        do {
            if sample.receivedDelta > 0 || sample.sentDelta > 0 {
                try upsertMinute(sample)
            }
            try upsertState(key: "last_ts", value: String(Int64(state.timestamp.timeIntervalSince1970)))
            try upsertState(key: "last_rx_total", value: String(state.receivedTotal))
            try upsertState(key: "last_tx_total", value: String(state.sentTotal))
            try execute("COMMIT;")
        } catch {
            try? execute("ROLLBACK;")
            throw error
        }
    }

    func record(networkDelta: NetworkUsageDelta) throws {
        guard networkDelta.receivedDelta > 0 || networkDelta.sentDelta > 0 else {
            return
        }

        try execute("BEGIN IMMEDIATE TRANSACTION;")
        do {
            try upsertNetworkMinute(networkDelta)
            try execute("COMMIT;")
        } catch {
            try? execute("ROLLBACK;")
            throw error
        }
    }

    func record(domainDeltas: [DomainUsageDelta]) throws {
        guard !domainDeltas.isEmpty else {
            return
        }

        try execute("BEGIN IMMEDIATE TRANSACTION;")
        do {
            for delta in domainDeltas where delta.receivedDelta > 0 || delta.sentDelta > 0 {
                try upsertDomainMinute(delta)
            }
            try execute("COMMIT;")
        } catch {
            try? execute("ROLLBACK;")
            throw error
        }
    }

    private func configure() throws {
        try execute("""
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA busy_timeout = 5000;
            PRAGMA foreign_keys = ON;
            """)
    }

    private func migrate() throws {
        try execute("""
            CREATE TABLE IF NOT EXISTS samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                rx_delta INTEGER NOT NULL,
                tx_delta INTEGER NOT NULL,
                rx_total INTEGER NOT NULL,
                tx_total INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples(ts);

            CREATE TABLE IF NOT EXISTS usage_minutes (
                minute_start INTEGER PRIMARY KEY,
                rx_bytes INTEGER NOT NULL,
                tx_bytes INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS domain_usage_minutes (
                minute_start INTEGER NOT NULL,
                domain TEXT NOT NULL,
                domain_hash TEXT NOT NULL,
                rx_bytes INTEGER NOT NULL,
                tx_bytes INTEGER NOT NULL,
                confidence INTEGER NOT NULL,
                PRIMARY KEY (minute_start, domain_hash)
            );

            CREATE INDEX IF NOT EXISTS idx_domain_usage_minutes_domain_hash
            ON domain_usage_minutes(domain_hash);

            CREATE INDEX IF NOT EXISTS idx_domain_usage_minutes_minute_start
            ON domain_usage_minutes(minute_start);

            CREATE TABLE IF NOT EXISTS network_usage_minutes (
                minute_start INTEGER NOT NULL,
                network_id TEXT NOT NULL,
                display_name TEXT NOT NULL,
                kind TEXT NOT NULL,
                interface_name TEXT NOT NULL,
                rx_bytes INTEGER NOT NULL,
                tx_bytes INTEGER NOT NULL,
                PRIMARY KEY (minute_start, network_id)
            );

            CREATE INDEX IF NOT EXISTS idx_network_usage_minutes_network_id
            ON network_usage_minutes(network_id);

            CREATE INDEX IF NOT EXISTS idx_network_usage_minutes_minute_start
            ON network_usage_minutes(minute_start);

            CREATE TABLE IF NOT EXISTS state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """)

        try execute("""
            INSERT OR IGNORE INTO usage_minutes (minute_start, rx_bytes, tx_bytes)
            SELECT (ts / 60) * 60, SUM(rx_delta), SUM(tx_delta)
            FROM samples
            WHERE rx_delta > 0 OR tx_delta > 0
            GROUP BY (ts / 60) * 60
            """)

        try execute("""
            PRAGMA user_version = 4;
            """)
    }

    private func upsertMinute(_ sample: UsageSample) throws {
        let sql = """
            INSERT INTO usage_minutes (minute_start, rx_bytes, tx_bytes)
            VALUES (?, ?, ?)
            ON CONFLICT(minute_start) DO UPDATE SET
                rx_bytes = rx_bytes + excluded.rx_bytes,
                tx_bytes = tx_bytes + excluded.tx_bytes
            """

        try withPreparedStatement(sql) { statement in
            try bind(minuteStart(for: sample.timestamp), to: 1, in: statement)
            try bind(sample.receivedDelta, to: 2, in: statement)
            try bind(sample.sentDelta, to: 3, in: statement)

            guard sqlite3_step(statement) == SQLITE_DONE else {
                throw UsageDatabaseError.stepFailed(lastErrorMessage())
            }
        }
    }

    private func upsertDomainMinute(_ delta: DomainUsageDelta) throws {
        let sql = """
            INSERT INTO domain_usage_minutes (
                minute_start,
                domain,
                domain_hash,
                rx_bytes,
                tx_bytes,
                confidence
            )
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(minute_start, domain_hash) DO UPDATE SET
                domain = excluded.domain,
                rx_bytes = rx_bytes + excluded.rx_bytes,
                tx_bytes = tx_bytes + excluded.tx_bytes,
                confidence = MAX(confidence, excluded.confidence)
            """

        try withPreparedStatement(sql) { statement in
            try bind(minuteStart(for: delta.timestamp), to: 1, in: statement)
            try bind(delta.domain, to: 2, in: statement)
            try bind(delta.domainHash, to: 3, in: statement)
            try bind(delta.receivedDelta, to: 4, in: statement)
            try bind(delta.sentDelta, to: 5, in: statement)
            try bind(Int64(delta.confidence), to: 6, in: statement)

            guard sqlite3_step(statement) == SQLITE_DONE else {
                throw UsageDatabaseError.stepFailed(lastErrorMessage())
            }
        }
    }

    private func upsertNetworkMinute(_ delta: NetworkUsageDelta) throws {
        let sql = """
            INSERT INTO network_usage_minutes (
                minute_start,
                network_id,
                display_name,
                kind,
                interface_name,
                rx_bytes,
                tx_bytes
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(minute_start, network_id) DO UPDATE SET
                display_name = excluded.display_name,
                kind = excluded.kind,
                interface_name = excluded.interface_name,
                rx_bytes = rx_bytes + excluded.rx_bytes,
                tx_bytes = tx_bytes + excluded.tx_bytes
            """

        try withPreparedStatement(sql) { statement in
            try bind(minuteStart(for: delta.timestamp), to: 1, in: statement)
            try bind(delta.networkID, to: 2, in: statement)
            try bind(delta.displayName, to: 3, in: statement)
            try bind(delta.kind, to: 4, in: statement)
            try bind(delta.interfaceName, to: 5, in: statement)
            try bind(delta.receivedDelta, to: 6, in: statement)
            try bind(delta.sentDelta, to: 7, in: statement)

            guard sqlite3_step(statement) == SQLITE_DONE else {
                throw UsageDatabaseError.stepFailed(lastErrorMessage())
            }
        }
    }

    private func minuteStart(for date: Date) -> Int64 {
        let timestamp = Int64(date.timeIntervalSince1970)
        return timestamp - (timestamp % 60)
    }

    private func upsertState(key: String, value: String) throws {
        let sql = """
            INSERT INTO state (key, value)
            VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """

        try withPreparedStatement(sql) { statement in
            try bind(key, to: 1, in: statement)
            try bind(value, to: 2, in: statement)

            guard sqlite3_step(statement) == SQLITE_DONE else {
                throw UsageDatabaseError.stepFailed(lastErrorMessage())
            }
        }
    }

    private func stateValues(for keys: [String]) throws -> [String: String] {
        let placeholders = Array(repeating: "?", count: keys.count).joined(separator: ", ")
        let sql = "SELECT key, value FROM state WHERE key IN (\(placeholders))"

        return try withPreparedStatement(sql) { statement in
            for (index, key) in keys.enumerated() {
                try bind(key, to: Int32(index + 1), in: statement)
            }

            var values: [String: String] = [:]
            while true {
                let result = sqlite3_step(statement)
                if result == SQLITE_DONE {
                    return values
                }
                guard result == SQLITE_ROW else {
                    throw UsageDatabaseError.stepFailed(lastErrorMessage())
                }

                guard
                    let keyPointer = sqlite3_column_text(statement, 0),
                    let valuePointer = sqlite3_column_text(statement, 1)
                else {
                    continue
                }

                values[String(cString: keyPointer)] = String(cString: valuePointer)
            }
        }
    }

    private func execute(_ sql: String) throws {
        guard sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else {
            throw UsageDatabaseError.executeFailed(lastErrorMessage())
        }
    }

    private func withPreparedStatement<T>(_ sql: String, _ body: (OpaquePointer) throws -> T) throws -> T {
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            throw UsageDatabaseError.prepareFailed(lastErrorMessage())
        }
        defer {
            sqlite3_finalize(statement)
        }
        return try body(statement)
    }

    private func bind(_ value: String, to index: Int32, in statement: OpaquePointer) throws {
        guard sqlite3_bind_text(statement, index, value, -1, SQLITE_TRANSIENT) == SQLITE_OK else {
            throw UsageDatabaseError.bindFailed(lastErrorMessage())
        }
    }

    private func bind(_ value: Int64, to index: Int32, in statement: OpaquePointer) throws {
        guard sqlite3_bind_int64(statement, index, value) == SQLITE_OK else {
            throw UsageDatabaseError.bindFailed(lastErrorMessage())
        }
    }

    private func bind(_ value: UInt64, to index: Int32, in statement: OpaquePointer) throws {
        guard value <= UInt64(Int64.max) else {
            throw UsageDatabaseError.invalidUnsignedInteger(value)
        }
        try bind(Int64(value), to: index, in: statement)
    }

    private func lastErrorMessage() -> String {
        Self.lastErrorMessage(db)
    }

    private static func lastErrorMessage(_ db: OpaquePointer?) -> String {
        guard let message = sqlite3_errmsg(db) else {
            return "unknown SQLite error"
        }
        return String(cString: message)
    }
}

private let SQLITE_TRANSIENT = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
