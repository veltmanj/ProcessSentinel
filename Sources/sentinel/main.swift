import Foundation
import SentinelCore

// Headless scanner: prints every process whose risk score is at or above a threshold.
// Usage: sentinel [--min SCORE] [--all] [--json]
//        sentinel --analyze PID     (in-depth report for one process)
//        sudo sentinel   (sees sockets and environments of all users' processes)
// Read-only: it never writes to the ledger or acts on processes.

let args = CommandLine.arguments
func value(_ flag: String) -> String? {
    args.firstIndex(of: flag).flatMap { args.indices.contains($0 + 1) ? args[$0 + 1] : nil }
}
let minScore = args.contains("--all") ? 0 : Int(value("--min") ?? "") ?? 20

if let pidText = value("--analyze"), let pid = Int32(pidText) {
    guard let report = DeepAnalyzer(engine: SentinelEngine()).analyzeSync(pid: pid) else {
        print("No such process: \(pid)"); exit(1)
    }
    print(report.plainText)
    exit(0)
}

let scanner = ProcessScanner()
let risk = RiskEngine()
let ledger = Ledger()
let start = Date()
let records = scanner.scan()
let rows = records.map { r -> (ProcessRecord, RiskAssessment, String) in
    let a = risk.assess(r)
    let mp = MonitoredProcess(record: r, assessment: a, identity: .of(r), disposition: .normal)
    return (r, a, ledger.match(mp)?.list.title ?? "-")
}
.filter { $0.1.score >= minScore }
.sorted { $0.1.score > $1.1.score }

if args.contains("--json") {
    struct Row: Encodable { let pid: Int32; let name: String; let path: String?; let signing: String; let score: Int; let ledger: String; let findings: [String] }
    let enc = JSONEncoder(); enc.outputFormatting = [.prettyPrinted]
    let data = try enc.encode(rows.map { Row(pid: $0.0.pid, name: $0.0.name, path: $0.0.path, signing: $0.0.signing.status.rawValue,
                                             score: $0.1.score, ledger: $0.2, findings: $0.1.findings.filter { $0.weight > 0 }.map { $0.title }) })
    print(String(decoding: data, as: UTF8.self))
} else {
    print("Scanned \(records.count) processes in \(String(format: "%.1f", Date().timeIntervalSince(start))) s; \(rows.count) with score ≥ \(minScore)\n")
    for (r, a, list) in rows {
        print("[\(String(format: "%3d", a.score))] \(r.name) (pid \(r.pid), \(r.user)) — \(r.signing.status.label)\(list == "-" ? "" : " — \(list)")")
        print("      \(r.path ?? "<no path>")")
        for f in a.findings where f.weight > 0 { print("      +\(f.weight) \(f.title): \(f.detail)") }
    }
}
