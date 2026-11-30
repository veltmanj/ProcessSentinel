import SentinelCore
import SwiftUI

struct LedgerTableView: View {
    @EnvironmentObject var model: AppModel
    let list: LedgerList
    @ViewState private var search = ""
    @ViewState private var sortOrder = [KeyPathComparator(\LedgerEntry.updatedAt, order: .reverse)]

    private var rows: [LedgerEntry] {
        model.ledger
            .filter { $0.list == list }
            .filter { search.isEmpty || $0.name.localizedCaseInsensitiveContains(search) || ($0.path ?? "").localizedCaseInsensitiveContains(search) }
            .sorted(using: sortOrder)
    }

    var body: some View {
        Group {
            if rows.isEmpty && search.isEmpty {
                Placeholder(text: emptyText)
            } else {
                Table(rows, selection: $model.selectedEntryID, sortOrder: $sortOrder) {
                    TableColumn("Name", value: \.name) { e in
                        HStack {
                            Text(e.name)
                            if !model.runningInstances(of: e).isEmpty {
                                Image(systemName: "circle.fill").font(.system(size: 6)).foregroundStyle(.green).help("Currently running")
                            }
                        }
                    }
                    .width(min: 120, ideal: 160)
                    TableColumn("Identity", value: \.identityDescription)
                        .width(min: 120, ideal: 200)
                    TableColumn("Score", value: \.lastScore) { e in ScoreView(score: e.lastScore) }
                        .width(90)
                    TableColumn("Updated", value: \.updatedAt) { e in
                        Text(e.updatedAt.formatted(date: .abbreviated, time: .shortened))
                    }
                    .width(min: 110, ideal: 130)
                }
            }
        }
        .navigationTitle(list.title)
        .navigationSubtitle("\(rows.count) entries")
        .searchable(text: $search, placement: .toolbar)
    }

    private var emptyText: String {
        switch list {
        case .whitelist: "No whitelisted processes yet. Mark processes as safe to add them."
        case .greylist: "Greylist is empty. Suspicious processes land here until you analyze them."
        case .blacklist: "No blacklisted processes."
        }
    }
}

struct LedgerEntryDetailView: View {
    @EnvironmentObject var model: AppModel
    let entry: LedgerEntry
    @ViewState private var note = ""
    @ViewState private var confirmRemove = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(spacing: 12) {
                    AppIcon(path: entry.path)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(entry.name).font(.title2.weight(.semibold))
                        Text(entry.identityDescription).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                    Spacer()
                    DispositionBadge(disposition: entry.list.disposition)
                }

                HStack {
                    ForEach(LedgerList.allCases.filter { $0 != entry.list }) { list in
                        Button { model.move(entry, to: list) } label: { Label("Move to \(list.title)", systemImage: list.icon) }
                            .tint(list.color)
                    }
                    Spacer()
                    if entry.quarantinedPath != nil {
                        Button("Restore from Quarantine") { Task { await model.restore(entry) } }
                    }
                    Button("Remove", role: .destructive) { confirmRemove = true }
                }

                let running = model.runningInstances(of: entry)
                if !running.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Running now").font(.headline)
                        ForEach(running) { p in
                            HStack {
                                Text("pid \(p.pid)").monospacedDigit()
                                Text(p.record.user).foregroundStyle(.secondary)
                                Spacer()
                                Button("Inspect") {
                                    model.sidebar = .allProcesses
                                    DispatchQueue.main.async { model.selectedPID = p.pid }
                                }
                                Button("Kill", role: .destructive) { Task { await model.kill(p, reason: "manual from ledger") } }
                            }
                        }
                    }
                }

                VStack(alignment: .leading, spacing: 6) {
                    Text("Details").font(.headline)
                    InfoRow(label: "Path", value: entry.path ?? "—")
                    if let q = entry.quarantinedPath { InfoRow(label: "Quarantined at", value: q, flag: .medium) }
                    InfoRow(label: "Signature", value: entry.signingStatus.label)
                    if let t = entry.teamID { InfoRow(label: "Team ID", value: t) }
                    if let i = entry.signingIdentifier { InfoRow(label: "Identifier", value: i) }
                    if let s = entry.sha256 { InfoRow(label: "SHA-256", value: s) }
                    InfoRow(label: "First seen", value: entry.firstSeen.formatted())
                    InfoRow(label: "Last score", value: String(entry.lastScore))
                    if !entry.reasons.isEmpty { InfoRow(label: "Indicators", value: entry.reasons.joined(separator: "\n")) }
                }

                VStack(alignment: .leading, spacing: 6) {
                    Text("Note").font(.headline)
                    TextField("Add a note", text: $note, axis: .vertical)
                        .lineLimit(2...6)
                        .onSubmit { model.updateNote(entry, note: note) }
                    Button("Save Note") { model.updateNote(entry, note: note) }
                        .disabled(note == entry.note)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text("History").font(.headline)
                    ForEach(entry.history.reversed()) { e in
                        HStack(alignment: .firstTextBaseline) {
                            Text(e.date.formatted(date: .abbreviated, time: .shortened))
                                .font(.caption.monospacedDigit()).foregroundStyle(.secondary).frame(width: 140, alignment: .leading)
                            Text(e.action).font(.callout).textSelection(.enabled)
                        }
                    }
                }
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .onAppear { note = entry.note }
        .onChange(of: entry.id) { _, _ in note = entry.note }
        .confirmationDialog("Remove \(entry.name) from the ledger?", isPresented: $confirmRemove) {
            Button("Remove", role: .destructive) { model.remove(entry) }
        } message: {
            Text("It will be evaluated again on the next scan.")
        }
    }
}

struct ActivityView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        List(model.activity) { e in
            HStack(alignment: .firstTextBaseline) {
                Image(systemName: icon(e.kind)).foregroundStyle(color(e.kind))
                Text(e.date.formatted(date: .omitted, time: .standard)).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                Text(e.message).textSelection(.enabled)
            }
        }
        .overlay { if model.activity.isEmpty { Placeholder(text: "No activity yet") } }
        .navigationTitle("Activity")
    }

    private func icon(_ k: ActivityEvent.Kind) -> String {
        switch k {
        case .info: "info.circle"
        case .warning: "exclamationmark.triangle"
        case .action: "hand.tap"
        case .error: "xmark.circle"
        }
    }

    private func color(_ k: ActivityEvent.Kind) -> Color {
        switch k {
        case .info: .secondary
        case .warning: .orange
        case .action: .blue
        case .error: .red
        }
    }
}
