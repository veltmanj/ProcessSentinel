import Foundation

public struct ScanResult: Sendable {
    public var processes: [MonitoredProcess]
    public var newlyGreylisted: [MonitoredProcess]
    public var blacklistedRunning: [MonitoredProcess]
    public var duration: TimeInterval
    public var date: Date
}

/// Orchestrates scanning, scoring and ledger classification.
public final class SentinelEngine: @unchecked Sendable {
    public let scanner = ProcessScanner()
    public let traffic = TrafficMonitor()
    public let ledger: Ledger
    public private(set) var vendors: TrustedVendors
    private let vendorsURL: URL
    private let queue = DispatchQueue(label: "ProcessSentinel.engine", qos: .userInitiated)

    /// Processes scoring at or above this are automatically put on the greylist.
    public var greylistThreshold: Int = 30

    public init(ledger: Ledger = Ledger(), directory: URL = Ledger.defaultDirectory) {
        self.ledger = ledger
        vendorsURL = directory.appendingPathComponent("trusted-vendors.json")
        if let data = try? Data(contentsOf: vendorsURL),
           let saved = try? JSONDecoder().decode(TrustedVendors.self, from: data) {
            vendors = saved
        } else {
            vendors = TrustedVendors()
        }
    }

    public var riskEngine: RiskEngine { RiskEngine(vendors: vendors) }

    public func scan(elevatedNetwork: Bool = false) async -> ScanResult {
        await withCheckedContinuation { continuation in
            queue.async { continuation.resume(returning: self.scanSync(elevatedNetwork: elevatedNetwork)) }
        }
    }

    public func scanSync(elevatedNetwork: Bool = false) -> ScanResult {
        let start = Date()
        var records = scanner.scan(elevatedNetwork: elevatedNetwork)
        let measured = traffic.sample()
        for i in records.indices { records[i].traffic = measured[records[i].pid] }
        let engine = riskEngine
        var processes: [MonitoredProcess] = []
        var newGrey: [MonitoredProcess] = []
        var black: [MonitoredProcess] = []

        for record in records {
            var mp = classify(record, engine: engine)
            if mp.disposition == .normal && mp.assessment.score >= greylistThreshold {
                let entry = ledger.record(mp, in: .greylist, action: "Auto-flagged (score \(mp.assessment.score))")
                mp.disposition = .greylisted
                mp.ledgerEntryID = entry.id
                newGrey.append(mp)
            }
            if mp.disposition == .blacklisted { black.append(mp) }
            processes.append(mp)
        }
        return ScanResult(processes: processes, newlyGreylisted: newGrey, blacklistedRunning: black,
                          duration: Date().timeIntervalSince(start), date: start)
    }

    /// Re-scans a single process (used after actions or for deep analysis).
    public func refresh(pid: Int32) -> MonitoredProcess? {
        guard var record = scanner.record(for: pid) else { return nil }
        record.traffic = traffic.current[pid]
        return classify(record, engine: riskEngine)
    }

    public func classify(_ record: ProcessRecord, engine: RiskEngine) -> MonitoredProcess {
        var mp = MonitoredProcess(record: record, assessment: engine.assess(record),
                                  identity: ProcessIdentity.of(record), disposition: .normal)
        if let entry = ledger.match(mp) {
            mp.disposition = entry.list.disposition
            mp.ledgerEntryID = entry.id
        }
        return mp
    }

    // MARK: - Verdicts

    @discardableResult
    public func markSafe(_ p: MonitoredProcess, note: String? = nil) -> LedgerEntry {
        ledger.record(p, in: .whitelist, note: note, action: "Marked safe")
    }

    @discardableResult
    public func markSuspicious(_ p: MonitoredProcess, note: String? = nil) -> LedgerEntry {
        ledger.record(p, in: .greylist, note: note, action: "Placed on greylist for review")
    }

    @discardableResult
    public func markMalicious(_ p: MonitoredProcess, note: String? = nil) -> LedgerEntry {
        ledger.record(p, in: .blacklist, note: note, action: "Marked malicious")
    }

    // MARK: - Vendors

    public func trustVendor(teamID: String, name: String) {
        vendors.vendors[teamID] = name
        saveVendors()
    }

    public func untrustVendor(teamID: String) {
        vendors.vendors[teamID] = nil
        saveVendors()
    }

    private func saveVendors() {
        try? FileManager.default.createDirectory(at: vendorsURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        try? enc.encode(vendors).write(to: vendorsURL, options: .atomic)
    }
}
