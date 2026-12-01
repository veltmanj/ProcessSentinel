import Foundation
import SentinelCore

// Headless scanner: prints every process whose risk score is at or above a threshold.
// Usage: sentinel [--min SCORE] [--all] [--json]
//        sentinel --analyze PID     (in-depth report for one process)
//        sentinel --traffic [SECONDS]            (data sent/received per process over SECONDS, default 5)
//        sentinel --capture PID [--seconds N]    (record and decode one process's packets; asks for admin rights)
//        sentinel --read-capture FILE --pid PID  (decode a pcap-ng recording made with tcpdump -i pktap,all)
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

if args.contains("--traffic") {
    let seconds = max(1, Double(value("--traffic") ?? "") ?? 5)
    let monitor = TrafficMonitor()
    monitor.sample()
    Thread.sleep(forTimeInterval: seconds)
    let names = Dictionary(ProcessEnumerator.allPIDs().compactMap(ProcessEnumerator.basicInfo).map { ($0.pid, $0.name) },
                           uniquingKeysWith: { a, _ in a })
    let rows = monitor.sample().filter { $0.value.rateIn > 0 || $0.value.rateOut > 0 }
        .sorted { $0.value.rateOut + $0.value.rateIn > $1.value.rateOut + $1.value.rateIn }
    print("Traffic over \(Int(seconds)) s — \(rows.count) active process(es)\n")
    for (pid, t) in rows {
        print("\(names[pid] ?? monitor.name(of: pid) ?? "?") (pid \(pid))  ↑ \(ByteFormat.rate(t.rateOut))  ↓ \(ByteFormat.rate(t.rateIn))"
            + "  total ↑ \(ByteFormat.size(t.bytesOut)) ↓ \(ByteFormat.size(t.bytesIn))")
        for f in t.flows.filter({ $0.rateIn > 0 || $0.rateOut > 0 }).prefix(5) {
            print("      \(f.proto) \(f.localAddress) → \(f.remoteAddress ?? "*")  ↑ \(ByteFormat.rate(f.rateOut))  ↓ \(ByteFormat.rate(f.rateIn))")
        }
    }
    exit(0)
}

if let file = value("--read-capture"), let pid = Int32(value("--pid") ?? "") {
    var result = PacketCapture.analyze(rawFile: URL(fileURLWithPath: file), pid: pid)
    result.name = ProcessEnumerator.basicInfo(pid)?.name ?? "pid \(pid)"
    print(result.plainText)
    exit(0)
}

if let pidText = value("--capture"), let pid = Int32(pidText) {
    guard let info = ProcessEnumerator.basicInfo(pid) else { print("No such process: \(pid)"); exit(1) }
    let seconds = min(120, max(1, Int(value("--seconds") ?? "") ?? 15))
    FileHandle.standardError.write(Data("Recording \(info.name) (pid \(pid)) for \(seconds) s — approve the administrator prompt…\n".utf8))
    switch PacketCapture.run(pid: pid, name: info.name, seconds: seconds) {
    case .success(let result):
        print(result.plainText)
        if let file = result.captureFile { print("\nPackets saved to \(file.path)") }
        exit(0)
    case .failure(let error):
        print(error.message)
        exit(1)
    }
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
