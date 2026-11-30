import SentinelCore
import SwiftUI

struct AnalysisReportView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let report: AnalysisReport
    let process: MonitoredProcess

    @ViewState private var note = ""
    @ViewState private var showMalicious = false

    private var recommendationColor: Color {
        switch report.recommendation {
        case .likelySafe: .green
        case .review: .orange
        case .likelyMalicious: .red
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                AppIcon(path: process.record.path)
                VStack(alignment: .leading) {
                    Text("Analysis of \(report.name)").font(.title3.weight(.semibold))
                    Text("pid \(report.pid) · \(report.generatedAt.formatted(date: .abbreviated, time: .standard))")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                VStack(alignment: .trailing) {
                    Text(report.recommendation.rawValue).font(.headline).foregroundStyle(recommendationColor)
                    ScoreView(score: report.score)
                }
            }
            .padding(16)
            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Findings").font(.headline)
                        if report.findings.isEmpty { Text("No risk indicators found.").foregroundStyle(.secondary) }
                        ForEach(report.findings) { FindingRow(finding: $0) }
                    }
                    ForEach(report.sections) { section in
                        VStack(alignment: .leading, spacing: 6) {
                            Text(section.title).font(.headline)
                            ForEach(section.items) { InfoRow(label: $0.label, value: $0.value, flag: $0.flag) }
                        }
                    }
                }
                .padding(16)
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            Divider()
            VStack(spacing: 10) {
                TextField("Analyst note (stored with the verdict)", text: $note)
                HStack {
                    Button("Copy Report") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(report.plainText, forType: .string)
                    }
                    if let sha = report.sha256 {
                        Button("VirusTotal") { model.lookUpHash(sha) }
                            .help("Opens virustotal.com with this file's SHA-256 (the file itself is not uploaded)")
                    }
                    Spacer()
                    Button("Close") { dismiss() }.keyboardShortcut(.cancelAction)
                    Button("Keep on Greylist") {
                        model.markSuspicious(process, note: note)
                        dismiss()
                    }
                    Button("Mark Safe") {
                        model.markSafe(process, note: note)
                        dismiss()
                    }
                    .tint(.green)
                    Button("Mark Malicious…") { showMalicious = true }
                        .tint(.red)
                }
            }
            .padding(16)
        }
        .frame(width: 760, height: 680)
        .sheet(isPresented: $showMalicious, onDismiss: { dismiss() }) {
            MaliciousSheet(process: process)
        }
    }
}
