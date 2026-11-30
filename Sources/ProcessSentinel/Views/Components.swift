import SentinelCore
import SwiftUI

extension Disposition {
    var color: Color {
        switch self {
        case .normal: .secondary
        case .whitelisted: .green
        case .greylisted: .orange
        case .blacklisted: .red
        }
    }
    var icon: String {
        switch self {
        case .normal: "circle"
        case .whitelisted: "checkmark.shield.fill"
        case .greylisted: "questionmark.diamond.fill"
        case .blacklisted: "xmark.octagon.fill"
        }
    }
}

extension LedgerList {
    var color: Color { disposition.color }
    var icon: String { disposition.icon }
}

extension Severity {
    var color: Color {
        switch self {
        case .info: .secondary
        case .low: .yellow
        case .medium: .orange
        case .high: .red
        case .critical: .purple
        }
    }
}

struct DispositionBadge: View {
    let disposition: Disposition
    var body: some View {
        Label(disposition.label, systemImage: disposition.icon)
            .font(.caption.weight(.semibold))
            .padding(.horizontal, 8).padding(.vertical, 3)
            .background(disposition.color.opacity(0.15), in: Capsule())
            .foregroundStyle(disposition.color)
    }
}

struct ScoreView: View {
    let score: Int
    var color: Color {
        switch RiskLevel(score: score) {
        case .low: .green
        case .medium: .orange
        case .high: .red
        }
    }
    var body: some View {
        HStack(spacing: 6) {
            Gauge(value: Double(score), in: 0...100) { EmptyView() }
                .gaugeStyle(.accessoryLinearCapacity)
                .tint(color)
                .frame(width: 50)
            Text("\(score)").monospacedDigit().foregroundStyle(color)
        }
    }
}

struct FindingRow: View {
    let finding: Finding
    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: finding.severity >= .high ? "exclamationmark.triangle.fill" : "info.circle")
                .foregroundStyle(finding.severity.color)
                .frame(width: 16)
            VStack(alignment: .leading, spacing: 2) {
                HStack {
                    Text(finding.title).fontWeight(.medium)
                    if finding.weight > 0 {
                        Text("+\(finding.weight)").font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                    }
                }
                Text(finding.detail).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
            }
        }
    }
}

struct InfoRow: View {
    let label: String
    let value: String
    var flag: Severity? = nil
    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label).foregroundStyle(.secondary).frame(width: 130, alignment: .trailing)
            Text(value).textSelection(.enabled).foregroundStyle(flag.map { $0 >= .medium ? $0.color : .primary } ?? .primary)
            if let flag, flag >= .low {
                Image(systemName: "exclamationmark.circle.fill").foregroundStyle(flag.color).help(flag.label)
            }
            Spacer(minLength: 0)
        }
        .font(.callout)
    }
}

struct AppIcon: View {
    let path: String?
    var body: some View {
        if let path {
            Image(nsImage: NSWorkspace.shared.icon(forFile: FileInspector.bundlePath(forExecutable: path) ?? path))
                .resizable().frame(width: 40, height: 40)
        } else {
            Image(systemName: "gearshape.2").font(.system(size: 28)).frame(width: 40, height: 40)
        }
    }
}
