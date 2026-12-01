import SentinelCore
import SwiftUI

struct ProcessDetailView: View {
    @EnvironmentObject var model: AppModel
    let process: MonitoredProcess

    @ViewState private var showReport = false
    @ViewState private var showMalicious = false
    @ViewState private var confirmKill = false
    @ViewState private var showCapture = false

    private var r: ProcessRecord { process.record }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                header
                actionBar
                Divider()

                section("Why it was flagged") {
                    let relevant = process.assessment.findings
                    if relevant.isEmpty {
                        Text("No risk indicators.").foregroundStyle(.secondary)
                    } else {
                        ForEach(relevant) { FindingRow(finding: $0) }
                    }
                }

                section("Identity") {
                    InfoRow(label: "Path", value: r.path ?? "unavailable")
                    InfoRow(label: "Signature", value: r.signing.status.label,
                            flag: [.unsigned, .invalid, .adHoc].contains(r.signing.status) ? .high : nil)
                    if let a = r.signing.authority { InfoRow(label: "Authority", value: a) }
                    if let t = r.signing.teamID {
                        InfoRow(label: "Team ID", value: t + (model.engine.vendors.vendorName(teamID: t).map { " — \($0)" } ?? ""))
                    }
                    if let i = r.signing.identifier { InfoRow(label: "Identifier", value: i) }
                    if let sha = r.sha256 { InfoRow(label: "SHA-256", value: sha) }
                    InfoRow(label: "Ledger identity", value: process.identity.description)
                }

                section("Process") {
                    InfoRow(label: "PID / Parent", value: "\(r.pid) ← \(r.parentName ?? "?") (\(r.ppid))")
                    InfoRow(label: "User", value: "\(r.user) (\(r.uid))")
                    if let s = r.startTime { InfoRow(label: "Started", value: s.formatted()) }
                    if !r.arguments.isEmpty { InfoRow(label: "Arguments", value: r.arguments.joined(separator: " ")) }
                    if !r.persistenceItems.isEmpty {
                        InfoRow(label: "Launch items", value: r.persistenceItems.joined(separator: "\n"), flag: .low)
                    }
                }

                section("Traffic") {
                    TrafficSection(traffic: r.traffic)
                    Button { showCapture = true } label: { Label("Capture Traffic…", systemImage: "waveform.path.ecg") }
                        .help("Record this process's packets for a short time and decode them (asks for an administrator password)")
                }

                section("Network (\(r.connections.count))") {
                    if r.connections.isEmpty {
                        Text("No open sockets visible. Use Full scan to include processes owned by other users.")
                            .font(.callout).foregroundStyle(.secondary)
                    } else {
                        ConnectionList(connections: r.connections)
                    }
                }
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .sheet(isPresented: $showReport) {
            if let report = model.reports[process.pid] {
                AnalysisReportView(report: report, process: process)
            }
        }
        .sheet(isPresented: $showMalicious) {
            MaliciousSheet(process: process)
        }
        .sheet(isPresented: $showCapture) {
            CaptureView(process: process)
        }
        .onChange(of: model.captureRequest, initial: true) { _, requested in
            if requested == process.pid {
                showCapture = true
                model.captureRequest = nil
            }
        }
        .confirmationDialog("Kill \(r.name) (pid \(r.pid))?", isPresented: $confirmKill) {
            Button("Kill", role: .destructive) { Task { await model.kill(process, reason: "manual") } }
        }
    }

    private var header: some View {
        HStack(alignment: .center, spacing: 12) {
            AppIcon(path: r.path)
            VStack(alignment: .leading, spacing: 4) {
                Text(r.name).font(.title2.weight(.semibold))
                Text(r.path ?? "Path unavailable").font(.caption).foregroundStyle(.secondary).lineLimit(2).textSelection(.enabled)
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 6) {
                DispositionBadge(disposition: process.disposition)
                ScoreView(score: process.score)
            }
        }
    }

    private var actionBar: some View {
        HStack(spacing: 8) {
            Button {
                Task {
                    await model.analyze(process)
                    if model.reports[process.pid] != nil { showReport = true }
                }
            } label: {
                if model.analyzing.contains(process.pid) {
                    ProgressView().controlSize(.small)
                } else {
                    Label("Analyze", systemImage: "magnifyingglass")
                }
            }
            .buttonStyle(.borderedProminent)
            .disabled(model.analyzing.contains(process.pid))

            if model.reports[process.pid] != nil {
                Button("View Report") { showReport = true }
            }

            Button { model.markSafe(process, note: "") } label: { Label("Safe", systemImage: "checkmark.shield") }
                .tint(.green)
                .disabled(process.disposition == .whitelisted)
            Button { showMalicious = true } label: { Label("Malicious…", systemImage: "xmark.octagon") }
                .tint(.red)
            if process.disposition == .normal {
                Button { model.markSuspicious(process) } label: { Label("Greylist", systemImage: "questionmark.diamond") }
            }

            Spacer()

            Menu {
                Button(model.suspended.contains(process.pid) ? "Resume" : "Suspend") { model.toggleSuspend(process) }
                Button("Kill…", role: .destructive) { confirmKill = true }
                Divider()
                if let path = r.path { Button("Reveal in Finder") { model.reveal(path) } }
                if let sha = r.sha256 { Button("Look Up Hash on VirusTotal") { model.lookUpHash(sha) } }
                if let team = r.signing.teamID, model.engine.vendors.vendorName(teamID: team) == nil,
                   [.developerID, .appStore].contains(r.signing.status) {
                    Divider()
                    Button("Trust Vendor \(team)") { model.trustVendor(of: process) }
                }
            } label: {
                Label("More", systemImage: "ellipsis.circle")
            }
            .fixedSize()
        }
        .controlSize(.regular)
    }

    @ViewBuilder
    private func section<Content: View>(_ title: String, @ViewBuilder _ content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.headline)
            content()
        }
    }
}

/// Transfer rates, totals and the busiest flows of a process.
struct TrafficSection: View {
    let traffic: ProcessTraffic?

    var body: some View {
        if let t = traffic, t.bytesIn + t.bytesOut > 0 {
            InfoRow(label: "Now", value: "↑ \(ByteFormat.rate(t.rateOut))   ↓ \(ByteFormat.rate(t.rateIn))")
            InfoRow(label: "Total", value: "↑ \(ByteFormat.size(t.bytesOut)) sent   ↓ \(ByteFormat.size(t.bytesIn)) received")
            if t.windowSeconds >= 30 {
                InfoRow(label: "Upload, last minute", value: "\(ByteFormat.rate(t.sustainedUploadRate)) on average",
                        flag: t.sustainedUploadRate >= 50_000 ? .medium : nil)
            }
            VStack(alignment: .leading, spacing: 4) {
                ForEach(t.flows.prefix(12)) { f in
                    HStack(spacing: 8) {
                        Text(f.proto).font(.caption.monospaced()).frame(width: 34, alignment: .leading)
                        Text(f.remoteAddress ?? "from any → \(f.localAddress)").font(.callout.monospaced()).lineLimit(1).truncationMode(.middle)
                        Spacer(minLength: 8)
                        Text("↑ \(ByteFormat.size(f.bytesOut))  ↓ \(ByteFormat.size(f.bytesIn))")
                            .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                        if f.rateOut >= 1 || f.rateIn >= 1 {
                            Text("\(ByteFormat.rate(f.rateOut + f.rateIn))").font(.caption.monospacedDigit()).foregroundStyle(.blue)
                        }
                    }
                    .textSelection(.enabled)
                }
                if t.flows.count > 12 {
                    Text("and \(t.flows.count - 12) more connections").font(.caption).foregroundStyle(.secondary)
                }
            }
        } else {
            Text("No data transferred since monitoring began.").font(.callout).foregroundStyle(.secondary)
        }
    }
}

struct ConnectionList: View {
    let connections: [NetworkConnection]
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            ForEach(connections) { c in
                HStack(spacing: 8) {
                    Text(c.proto).font(.caption.monospaced()).frame(width: 34, alignment: .leading)
                    if c.isListening {
                        Image(systemName: "arrow.down.to.line").foregroundStyle(c.isExposed ? .orange : .secondary)
                        Text("listening on \(c.localAddress)").font(.callout.monospaced())
                    } else {
                        Image(systemName: "arrow.up.right").foregroundStyle(c.hasExternalPeer ? .blue : .secondary)
                        Text("\(c.localAddress) → \(c.remoteAddress ?? "?")").font(.callout.monospaced())
                    }
                    if let s = c.state { Text(s).font(.caption).foregroundStyle(.secondary) }
                }
                .textSelection(.enabled)
            }
        }
    }
}

struct MaliciousSheet: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let process: MonitoredProcess
    @ViewState private var options = AppModel.MaliciousOptions()

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("Mark \(process.name) as malicious", systemImage: "xmark.octagon.fill")
                .font(.title3.weight(.semibold)).foregroundStyle(.red)
            Text("The process identity is added to the blacklist. Future instances are detected (and killed, if auto-kill is on) even when renamed, as long as the binary hash matches.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)

            Toggle("Kill the running process now", isOn: $options.kill)
            Toggle("Disable its launch items (\(process.record.persistenceItems.count) found)", isOn: $options.disablePersistence)
                .disabled(process.record.persistenceItems.isEmpty)
            Toggle("Block incoming connections in the macOS firewall (admin)", isOn: $options.blockIncoming)
                .disabled(process.record.path == nil)
            Toggle("Move the binary to quarantine (can be restored later)", isOn: $options.quarantine)
                .disabled(process.record.path == nil || !process.record.binaryExists || process.record.signing.status == .applePlatform)
            if process.record.signing.status == .applePlatform {
                Text("This is a macOS system binary; quarantining it is disabled.").font(.caption).foregroundStyle(.orange)
            }

            TextField("Note (why is this malicious?)", text: $options.note, axis: .vertical)
                .lineLimit(2...4)

            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Blacklist") {
                    let opts = options
                    dismiss()
                    Task { await model.markMalicious(process, options: opts) }
                }
                .keyboardShortcut(.defaultAction)
                .tint(.red)
            }
        }
        .padding(20)
        .frame(width: 480)
    }
}
