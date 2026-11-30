import SentinelCore
import SwiftUI

struct ContentView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        NavigationSplitView {
            SidebarView()
                .navigationSplitViewColumnWidth(min: 190, ideal: 210)
        } content: {
            Group {
                switch model.sidebar ?? .flagged {
                case .allProcesses:
                    ProcessTableView(title: "All Processes", processes: model.processes)
                case .flagged:
                    ProcessTableView(title: "Flagged", processes: model.flagged,
                                     emptyMessage: "No suspicious processes. Anything scoring ≥ \(model.threshold) is flagged automatically.")
                case .network:
                    ProcessTableView(title: "Network Activity", processes: model.networkActive)
                case .list(let list):
                    LedgerTableView(list: list)
                case .activity:
                    ActivityView()
                }
            }
            .navigationSplitViewColumnWidth(min: 480, ideal: 620)
        } detail: {
            switch model.sidebar ?? .flagged {
            case .list:
                if let entry = model.entry(id: model.selectedEntryID) {
                    LedgerEntryDetailView(entry: entry)
                } else {
                    Placeholder(text: "Select a ledger entry")
                }
            case .activity:
                Placeholder(text: "Activity log")
            default:
                if let p = model.process(pid: model.selectedPID) {
                    ProcessDetailView(process: p)
                } else {
                    Placeholder(text: "Select a process to inspect it")
                }
            }
        }
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                if model.isScanning { ProgressView().controlSize(.small) }
                Button { Task { await model.scan() } } label: { Label("Scan", systemImage: "arrow.clockwise") }
                    .help("Scan now (⌘R)")
                    .disabled(model.isScanning)
                Button { Task { await model.scan(elevated: true) } } label: { Label("Full scan", systemImage: "lock.shield") }
                    .help("Include sockets of system and other users' processes (asks for an administrator password)")
                    .disabled(model.isScanning)
            }
        }
        .onChange(of: model.sidebar) { _, _ in
            model.selectedPID = nil
            model.selectedEntryID = nil
        }
    }
}

struct SidebarView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        List(selection: $model.sidebar) {
            Section("Monitor") {
                row("Flagged", "exclamationmark.triangle", .flagged, model.flagged.count, .orange)
                row("All Processes", "list.bullet", .allProcesses, model.processes.count)
                row("Network Activity", "network", .network, model.networkActive.count)
            }
            Section("Ledger") {
                row("Whitelist", "checkmark.shield", .list(.whitelist), model.count(.whitelist), .green)
                row("Greylist", "questionmark.diamond", .list(.greylist), model.count(.greylist), .orange)
                row("Blacklist", "xmark.octagon", .list(.blacklist), model.count(.blacklist), .red)
            }
            Section("Log") {
                row("Activity", "clock", .activity, nil)
            }
        }
        .safeAreaInset(edge: .bottom) {
            VStack(alignment: .leading, spacing: 2) {
                if let scan = model.lastScan {
                    Text("Last scan \(scan.date.formatted(date: .omitted, time: .standard))")
                    Text("\(scan.processes.count) processes · \(String(format: "%.1f", scan.duration)) s")
                } else {
                    Text("Scanning…")
                }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(10)
        }
    }

    private func row(_ title: String, _ icon: String, _ item: SidebarItem, _ count: Int?, _ tint: Color = .secondary) -> some View {
        Label {
            HStack {
                Text(title)
                Spacer()
                if let count, count > 0 { Text("\(count)").monospacedDigit().foregroundStyle(.secondary) }
            }
        } icon: {
            Image(systemName: icon).foregroundStyle(tint)
        }
        .tag(item)
    }
}

struct Placeholder: View {
    let text: String
    var body: some View {
        Text(text).foregroundStyle(.secondary).frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
