import SentinelCore
import SwiftUI

struct ProcessTableView: View {
    @EnvironmentObject var model: AppModel
    let title: String
    let processes: [MonitoredProcess]
    var emptyMessage = "No processes"

    @ViewState private var search = ""
    @ViewState private var sortOrder = [KeyPathComparator(\MonitoredProcess.dispositionRank, order: .reverse),
                                    KeyPathComparator(\MonitoredProcess.score, order: .reverse)]

    private var rows: [MonitoredProcess] {
        let filtered = search.isEmpty ? processes : processes.filter {
            $0.name.localizedCaseInsensitiveContains(search)
                || ($0.record.path ?? "").localizedCaseInsensitiveContains(search)
                || String($0.pid) == search
                || ($0.record.signing.teamID ?? "").localizedCaseInsensitiveContains(search)
        }
        return filtered.sorted(using: sortOrder)
    }

    var body: some View {
        Group {
            if processes.isEmpty && !model.isScanning {
                Placeholder(text: emptyMessage)
            } else {
                Table(rows, selection: $model.selectedPID, sortOrder: $sortOrder) {
                    TableColumn("", value: \.dispositionRank) { p in
                        Image(systemName: p.disposition.icon).foregroundStyle(p.disposition.color)
                            .help(p.disposition.label)
                    }
                    .width(22)
                    TableColumn("Name", value: \.name) { p in
                        Text(p.name).fontWeight(p.disposition == .normal ? .regular : .semibold)
                    }
                    .width(min: 120, ideal: 170)
                    TableColumn("PID", value: \.pid) { p in Text(String(p.pid)).monospacedDigit() }
                        .width(55)
                    TableColumn("User", value: \.user)
                        .width(min: 50, ideal: 80)
                    TableColumn("Signature", value: \.signer) { p in
                        Text(p.record.signing.status == .developerID || p.record.signing.status == .appStore
                             ? (model.engine.vendors.vendorName(teamID: p.record.signing.teamID) ?? p.signer)
                             : p.signer)
                            .foregroundStyle(signatureColor(p.record.signing.status))
                    }
                    .width(min: 90, ideal: 120)
                    TableColumn("Net", value: \.connectionCount) { p in
                        NetSummary(record: p.record)
                    }
                    .width(70)
                    TableColumn("Traffic", value: \.uploadRate) { p in
                        TrafficSummary(traffic: p.record.traffic)
                    }
                    .width(min: 110, ideal: 140)
                    TableColumn("Risk", value: \.score) { p in ScoreView(score: p.score) }
                        .width(90)
                }
                .contextMenu(forSelectionType: Int32.self) { pids in
                    if let pid = pids.first, let p = model.process(pid: pid) {
                        ProcessContextMenu(process: p)
                    }
                }
            }
        }
        .navigationTitle(title)
        .navigationSubtitle("\(processes.count) processes")
        .searchable(text: $search, placement: .toolbar, prompt: "Name, path, PID or team ID")
    }

    private func signatureColor(_ s: SigningStatus) -> Color {
        switch s {
        case .unsigned, .invalid: .red
        case .adHoc, .otherSigned: .orange
        default: .primary
        }
    }
}

struct NetSummary: View {
    let record: ProcessRecord
    var body: some View {
        let listen = record.listeningConnections.filter(\.isExposed).count
        let out = record.externalConnections.count
        HStack(spacing: 4) {
            if listen > 0 {
                Label("\(listen)", systemImage: "arrow.down.to.line").foregroundStyle(.orange)
                    .help("\(listen) socket(s) accepting connections from the network")
            }
            if out > 0 {
                Label("\(out)", systemImage: "arrow.up.right").foregroundStyle(.blue)
                    .help("\(out) connection(s) to internet hosts")
            }
        }
        .labelStyle(.titleAndIcon)
        .font(.caption.monospacedDigit())
    }
}

/// Current upload and download rate of a process.
struct TrafficSummary: View {
    let traffic: ProcessTraffic?
    var body: some View {
        if let t = traffic, t.rateOut >= 1 || t.rateIn >= 1 {
            HStack(spacing: 6) {
                Text("↑ \(ByteFormat.rate(t.rateOut))").foregroundStyle(t.rateOut >= 50_000 ? .orange : .primary)
                Text("↓ \(ByteFormat.rate(t.rateIn))").foregroundStyle(.secondary)
            }
            .font(.caption.monospacedDigit())
            .lineLimit(1)
            .help("Sent \(ByteFormat.size(t.bytesOut)), received \(ByteFormat.size(t.bytesIn)) in total")
        }
    }
}

struct ProcessContextMenu: View {
    @EnvironmentObject var model: AppModel
    let process: MonitoredProcess

    var body: some View {
        Button("Analyze") { Task { await model.analyze(process) } }
        Button("Capture Traffic…") {
            model.selectedPID = process.pid
            model.captureRequest = process.pid
        }
        Divider()
        Button("Mark Safe (Whitelist)") { model.markSafe(process, note: "") }
        Button("Add to Greylist") { model.markSuspicious(process) }
        Divider()
        Button(model.suspended.contains(process.pid) ? "Resume" : "Suspend") { model.toggleSuspend(process) }
        Button("Kill", role: .destructive) { Task { await model.kill(process, reason: "manual") } }
        if let path = process.record.path {
            Divider()
            Button("Reveal in Finder") { model.reveal(path) }
            Button("Copy Path") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(path, forType: .string)
            }
        }
    }
}
