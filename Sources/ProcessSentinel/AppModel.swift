import AppKit
import SentinelCore
import SwiftUI

struct ActivityEvent: Identifiable, Hashable {
    enum Kind { case info, warning, action, error }
    let id = UUID()
    let date = Date()
    let kind: Kind
    let message: String
}

enum SidebarItem: Hashable {
    case allProcesses, flagged, network
    case list(LedgerList)
    case activity
}

@MainActor
final class AppModel: ObservableObject {
    let engine = SentinelEngine()
    lazy var analyzer = DeepAnalyzer(engine: engine)

    @Published var processes: [MonitoredProcess] = []
    @Published var ledger: [LedgerEntry] = []
    @Published var activity: [ActivityEvent] = []
    @Published var isScanning = false
    @Published var lastScan: ScanResult?
    @Published var sidebar: SidebarItem? = .flagged
    @Published var selectedPID: Int32?
    @Published var selectedEntryID: UUID?
    @Published var reports: [Int32: AnalysisReport] = [:]
    @Published var analyzing: Set<Int32> = []
    @Published var suspended: Set<Int32> = []
    /// Set to a PID to open the traffic capture sheet for it.
    @Published var captureRequest: Int32?

    // Settings (persisted in UserDefaults)
    @AppStorage("autoScan") var autoScan = true { didSet { scheduleTimer() } }
    @AppStorage("scanInterval") var scanInterval = 30.0 { didSet { scheduleTimer() } }
    @AppStorage("greylistThreshold") var threshold = 30 { didSet { engine.greylistThreshold = threshold } }
    @AppStorage("autoKillBlacklisted") var autoKillBlacklisted = true
    @AppStorage("notifyOnNewSuspicious") var notifyOnNewSuspicious = true

    private var timer: Timer?
    private var meterTimer: Timer?
    private var isSampling = false
    /// Seconds between traffic measurements.
    static let meterInterval = 3.0

    init() {
        engine.greylistThreshold = threshold
        reloadLedger()
        scheduleTimer()
        meterTimer = Timer.scheduledTimer(withTimeInterval: Self.meterInterval, repeats: true) { [weak self] _ in
            Task { @MainActor in await self?.sampleTraffic() }
        }
        Task { await scan() }
    }

    // MARK: - Derived

    var flagged: [MonitoredProcess] {
        processes.filter { $0.disposition == .greylisted || $0.disposition == .blacklisted }
    }

    var networkActive: [MonitoredProcess] {
        processes.filter {
            !$0.record.connections.isEmpty || ($0.record.traffic.map { $0.bytesIn + $0.bytesOut > 0 } ?? false)
        }
    }

    func process(pid: Int32?) -> MonitoredProcess? {
        guard let pid else { return nil }
        return processes.first { $0.pid == pid }
    }

    func entry(id: UUID?) -> LedgerEntry? {
        guard let id else { return nil }
        return ledger.first { $0.id == id }
    }

    func runningInstances(of entry: LedgerEntry) -> [MonitoredProcess] {
        processes.filter { $0.ledgerEntryID == entry.id }
    }

    func count(_ list: LedgerList) -> Int { ledger.filter { $0.list == list }.count }

    // MARK: - Scanning

    func scan(elevated: Bool = false) async {
        guard !isScanning else { return }
        isScanning = true
        let result = await engine.scan(elevatedNetwork: elevated)
        isScanning = false
        lastScan = result
        processes = result.processes.sorted { ($0.dispositionRank, $0.score) > ($1.dispositionRank, $1.score) }
        reloadLedger()

        for p in result.newlyGreylisted {
            log(.warning, "New suspicious process: \(p.name) (pid \(p.pid), score \(p.score))")
        }
        if notifyOnNewSuspicious && !result.newlyGreylisted.isEmpty && NSApp?.isActive == false {
            NSApp?.requestUserAttention(.informationalRequest)
        }
        if autoKillBlacklisted {
            for p in result.blacklistedRunning { await kill(p, reason: "blacklisted") }
        }
    }

    private func scheduleTimer() {
        timer?.invalidate()
        guard autoScan else { return }
        timer = Timer.scheduledTimer(withTimeInterval: max(5, scanInterval), repeats: true) { [weak self] _ in
            Task { @MainActor in await self?.scan() }
        }
    }

    /// Refreshes the transfer rates between full scans.
    private func sampleTraffic() async {
        guard !isSampling else { return }
        isSampling = true
        let monitor = engine.traffic
        let measured = await background { monitor.sample() }
        isSampling = false

        var updated = processes
        var changed = false
        for i in updated.indices where updated[i].record.traffic != measured[updated[i].pid] {
            updated[i].record.traffic = measured[updated[i].pid]
            changed = true
        }
        if changed { processes = updated }
    }

    func reloadLedger() {
        ledger = engine.ledger.all.sorted { $0.updatedAt > $1.updatedAt }
    }

    // MARK: - Analysis

    func analyze(_ p: MonitoredProcess) async {
        analyzing.insert(p.pid)
        let report = await analyzer.analyze(pid: p.pid)
        analyzing.remove(p.pid)
        if let report {
            reports[p.pid] = report
            log(.info, "Analyzed \(p.name): \(report.recommendation.rawValue) (score \(report.score))")
        } else {
            log(.error, "\(p.name) (pid \(p.pid)) exited before it could be analyzed")
        }
    }

    /// Records the process's packets (administrator prompt) and decodes them.
    /// Creating `stopFile` ends the recording early; the results are written next to it.
    func capture(_ p: MonitoredProcess, seconds: Int, stopFile: URL) async -> Result<CaptureResult, CaptureError> {
        let pid = p.pid, name = p.name
        log(.action, "Recording traffic of \(name) (pid \(pid)) for \(seconds) s")
        let outcome = await background {
            PacketCapture.run(pid: pid, name: name, seconds: seconds,
                              directory: stopFile.deletingLastPathComponent(), stopFile: stopFile)
        }
        switch outcome {
        case .success(let r):
            log(.info, "Captured \(r.packetCount) packets of \(name): \(r.conversations.count) connection(s), "
                + "\(ByteFormat.size(UInt64(r.bytesOut))) sent, \(ByteFormat.size(UInt64(r.bytesIn))) received")
        case .failure(let error):
            log(.error, "Capture of \(name) failed: \(error.message)")
        }
        return outcome
    }

    // MARK: - Verdicts

    func markSafe(_ p: MonitoredProcess, note: String) {
        engine.markSafe(p, note: note)
        log(.action, "Whitelisted \(p.name) — \(p.identity.description)")
        refreshDispositions()
    }

    func markSuspicious(_ p: MonitoredProcess, note: String = "") {
        engine.markSuspicious(p, note: note.isEmpty ? nil : note)
        log(.action, "Greylisted \(p.name) for review")
        refreshDispositions()
    }

    struct MaliciousOptions {
        var kill = true
        var blockIncoming = false
        var quarantine = false
        var disablePersistence = true
        var note = ""
    }

    func markMalicious(_ p: MonitoredProcess, options: MaliciousOptions) async {
        let entry = engine.markMalicious(p, note: options.note)
        log(.action, "Blacklisted \(p.name) — \(p.identity.description)")
        let path = p.record.path

        if options.disablePersistence {
            for plist in p.record.persistenceItems {
                let o = await background { ProcessActions.disablePersistence(plist: plist) }
                record(o, entry: entry.id)
            }
        }
        if options.blockIncoming, let path {
            let o = await background { ProcessActions.blockIncoming(path: path) }
            record(o, entry: entry.id)
        }
        if options.kill { await kill(p, reason: "marked malicious") }
        if options.quarantine, let path, p.record.binaryExists {
            let o = await background { ProcessActions.quarantine(path: path) }
            record(o, entry: entry.id)
            if o.success { engine.ledger.update(entry.id) { $0.quarantinedPath = o.newPath } }
        }
        refreshDispositions()
    }

    func move(_ entry: LedgerEntry, to list: LedgerList) {
        engine.ledger.move(entry.id, to: list, action: "Moved to \(list.title)")
        log(.action, "Moved \(entry.name) to \(list.title)")
        refreshDispositions()
    }

    func remove(_ entry: LedgerEntry) {
        engine.ledger.remove(entry.id)
        log(.action, "Removed \(entry.name) from the ledger")
        if selectedEntryID == entry.id { selectedEntryID = nil }
        refreshDispositions()
    }

    func updateNote(_ entry: LedgerEntry, note: String) {
        engine.ledger.update(entry.id) { $0.note = note }
        reloadLedger()
    }

    func restore(_ entry: LedgerEntry) async {
        guard let q = entry.quarantinedPath, let original = entry.path else { return }
        let o = await background { ProcessActions.restore(quarantined: q, to: original) }
        record(o, entry: entry.id)
        if o.success { engine.ledger.update(entry.id) { $0.quarantinedPath = nil } }
        reloadLedger()
    }

    func trustVendor(of p: MonitoredProcess) {
        guard let team = p.record.signing.teamID else { return }
        let name = p.record.signing.authority?.replacingOccurrences(of: "Developer ID Application: ", with: "") ?? team
        engine.trustVendor(teamID: team, name: name)
        log(.action, "Trusted vendor \(name) (\(team))")
        Task { await scan() }
    }

    /// Re-applies ledger dispositions to the current process list without a full rescan.
    private func refreshDispositions() {
        let risk = engine.riskEngine
        processes = processes.map { engine.classify($0.record, engine: risk) }
        reloadLedger()
    }

    // MARK: - Process control

    func kill(_ p: MonitoredProcess, reason: String) async {
        let pid = p.pid
        let o = await background { ProcessActions.terminate(pid: pid) }
        log(o.success ? .action : .error, "Kill \(p.name) (\(reason)): \(o.message)")
        if let id = p.ledgerEntryID { engine.ledger.update(id) { $0.history.append(LedgerEvent(action: "Killed pid \(pid) (\(reason))")) } }
        if o.success { processes.removeAll { $0.pid == pid } }
        reloadLedger()
    }

    func toggleSuspend(_ p: MonitoredProcess) {
        let o: ProcessActions.Outcome
        if suspended.contains(p.pid) {
            o = ProcessActions.resume(pid: p.pid)
            if o.success { suspended.remove(p.pid) }
        } else {
            o = ProcessActions.suspend(pid: p.pid)
            if o.success { suspended.insert(p.pid) }
        }
        log(o.success ? .action : .error, "\(p.name): \(o.message)")
    }

    func reveal(_ path: String) {
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
    }

    /// Opens a VirusTotal lookup for the binary's hash (only the hash leaves the machine, on request).
    func lookUpHash(_ sha: String) {
        if let url = URL(string: "https://www.virustotal.com/gui/file/\(sha)") { NSWorkspace.shared.open(url) }
    }

    // MARK: - Helpers

    func log(_ kind: ActivityEvent.Kind, _ message: String) {
        activity.insert(ActivityEvent(kind: kind, message: message), at: 0)
        if activity.count > 500 { activity.removeLast(activity.count - 500) }
    }

    private func record(_ o: ProcessActions.Outcome, entry: UUID) {
        log(o.success ? .action : .error, o.message)
        engine.ledger.update(entry) { $0.history.append(LedgerEvent(action: o.message)) }
    }

    private func background<T: Sendable>(_ work: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { c in
            DispatchQueue.global(qos: .userInitiated).async { c.resume(returning: work()) }
        }
    }
}
