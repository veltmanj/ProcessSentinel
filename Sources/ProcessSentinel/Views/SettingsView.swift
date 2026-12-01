import SentinelCore
import SwiftUI

struct SettingsView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var updater: UpdaterModel
    @ViewState private var newTeamID = ""
    @ViewState private var newVendorName = ""
    @ViewState private var vendorRevision = 0

    var body: some View {
        TabView {
            Form {
                Section("Monitoring") {
                    Toggle("Scan automatically", isOn: $model.autoScan)
                    Picker("Interval", selection: $model.scanInterval) {
                        Text("10 seconds").tag(10.0)
                        Text("30 seconds").tag(30.0)
                        Text("1 minute").tag(60.0)
                        Text("5 minutes").tag(300.0)
                    }
                    .disabled(!model.autoScan)
                    Stepper("Greylist threshold: \(model.threshold)", value: $model.threshold, in: 5...90, step: 5)
                    Text("Processes with a risk score at or above the threshold are placed on the greylist automatically.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Section("Enforcement") {
                    Toggle("Kill blacklisted processes when they start", isOn: $model.autoKillBlacklisted)
                    Toggle("Bounce the Dock icon for new suspicious processes", isOn: $model.notifyOnNewSuspicious)
                }
                Section("Updates") {
                    LabeledContent("Version", value: updater.currentVersion)
                    if updater.isAvailable {
                        Toggle("Check for updates automatically", isOn: $updater.automaticallyChecks)
                        LabeledContent("Last checked") {
                            HStack {
                                Text(updater.lastCheck?.formatted(date: .abbreviated, time: .shortened) ?? "never")
                                    .foregroundStyle(.secondary)
                                Button("Check Now") { updater.checkForUpdates() }
                                    .disabled(!updater.canCheckForUpdates)
                            }
                        }
                    } else {
                        Text("Updates are only available in the bundled app, not when run with swift run.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                Section("Data") {
                    LabeledContent("Ledger") {
                        Button("Show in Finder") { model.reveal(model.engine.ledger.fileURL.path) }
                    }
                }
            }
            .formStyle(.grouped)
            .tabItem { Label("General", systemImage: "gearshape") }

            VStack(alignment: .leading) {
                Text("Processes with a valid Developer ID or App Store signature from these teams count as mainstream software.")
                    .font(.callout).foregroundStyle(.secondary)
                List {
                    ForEach(model.engine.vendors.vendors.sorted { $0.value < $1.value }, id: \.key) { team, name in
                        HStack {
                            Text(name)
                            Spacer()
                            Text(team).font(.callout.monospaced()).foregroundStyle(.secondary)
                            Button { model.engine.untrustVendor(teamID: team); vendorRevision += 1 } label: {
                                Image(systemName: "minus.circle")
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                }
                .id(vendorRevision)
                HStack {
                    TextField("Team ID", text: $newTeamID).frame(width: 120)
                    TextField("Vendor name", text: $newVendorName)
                    Button("Add") {
                        model.engine.trustVendor(teamID: newTeamID.trimmingCharacters(in: .whitespaces).uppercased(),
                                                 name: newVendorName.isEmpty ? newTeamID : newVendorName)
                        newTeamID = ""; newVendorName = ""; vendorRevision += 1
                    }
                    .disabled(newTeamID.trimmingCharacters(in: .whitespaces).count != 10)
                }
            }
            .padding()
            .tabItem { Label("Trusted Vendors", systemImage: "building.2") }
        }
        .frame(width: 560, height: 560)
    }
}
