import AppKit
import SentinelCore
import SwiftUI

/// Records one process's packets for a short time and shows what could be decoded.
struct CaptureView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let process: MonitoredProcess

    private enum Phase {
        case idle
        case recording
        case done(CaptureResult)
        case failed(String)
    }

    @ViewState private var phase = Phase.idle
    @ViewState private var seconds = 15
    @ViewState private var directory = PacketCapture.defaultDirectory()
    @ViewState private var selection: String?

    private var stopFile: URL { directory.appendingPathComponent("stop") }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                AppIcon(path: process.record.path)
                VStack(alignment: .leading) {
                    Text("Traffic of \(process.name)").font(.title3.weight(.semibold))
                    Text("pid \(process.pid)").font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                if case .done(let result) = phase {
                    VStack(alignment: .trailing, spacing: 2) {
                        Text("↑ \(ByteFormat.size(UInt64(result.bytesOut)))   ↓ \(ByteFormat.size(UInt64(result.bytesIn)))")
                            .font(.headline.monospacedDigit())
                        Text("\(result.conversations.count) connections · \(result.packetCount) packets · \(result.seconds) s")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            .padding(16)
            Divider()

            Group {
                switch phase {
                case .idle: intro
                case .recording: recording
                case .done(let result): results(result)
                case .failed(let message): failure(message)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            Divider()
            footer.padding(16)
        }
        .frame(width: 880, height: 660)
        .onDisappear {
            // Ends a recording that is still running and removes the temporary files.
            FileManager.default.createFile(atPath: stopFile.path, contents: nil)
            if case .recording = phase { return }
            try? FileManager.default.removeItem(at: directory)
        }
    }

    // MARK: - Phases

    private var intro: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Record the packets this process sends and receives, then decode them.")
                .font(.headline)
            VStack(alignment: .leading, spacing: 8) {
                Label("Unencrypted traffic (plain HTTP, DNS, simple remote shells) is shown as readable text, in both directions.",
                      systemImage: "text.alignleft")
                Label("Encrypted traffic (HTTPS, SSH, QUIC) cannot be read. You see the server it talks to, and how much is sent and received.",
                      systemImage: "lock")
                Label("Recording needs administrator rights. All traffic on this Mac is recorded for the chosen time; everything not belonging to this process is discarded right after.",
                      systemImage: "person.badge.key")
            }
            .font(.callout)
            .foregroundStyle(.secondary)

            Picker("Duration", selection: $seconds) {
                Text("10 seconds").tag(10)
                Text("15 seconds").tag(15)
                Text("30 seconds").tag(30)
                Text("60 seconds").tag(60)
            }
            .pickerStyle(.segmented)
            .frame(width: 420)
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    private var recording: some View {
        VStack(spacing: 12) {
            ProgressView()
            Text("Recording for \(seconds) seconds").font(.headline)
            Text("Approve the administrator prompt if it is showing. The recording starts after that.")
                .font(.callout).foregroundStyle(.secondary)
            Button("Stop Now") { FileManager.default.createFile(atPath: stopFile.path, contents: nil) }
        }
    }

    private func failure(_ message: String) -> some View {
        VStack(spacing: 10) {
            Image(systemName: "exclamationmark.triangle").font(.largeTitle).foregroundStyle(.orange)
            Text("The capture did not complete").font(.headline)
            Text(message).font(.callout).foregroundStyle(.secondary).multilineTextAlignment(.center).textSelection(.enabled)
        }
        .padding(24)
    }

    @ViewBuilder
    private func results(_ result: CaptureResult) -> some View {
        if result.conversations.isEmpty {
            VStack(spacing: 8) {
                Image(systemName: "moon.zzz").font(.largeTitle).foregroundStyle(.secondary)
                Text("No packets from this process").font(.headline)
                Text("\(process.name) did not send or receive anything during the \(result.seconds) seconds recorded.")
                    .font(.callout).foregroundStyle(.secondary)
            }
        } else {
            HSplitView {
                List(result.conversations, selection: $selection) { c in
                    ConversationRow(conversation: c).tag(c.id)
                }
                .frame(minWidth: 280, idealWidth: 320, maxWidth: 400)

                Group {
                    if let c = result.conversations.first(where: { $0.id == selection }) ?? result.conversations.first {
                        ConversationDetail(conversation: c)
                    }
                }
                .frame(minWidth: 400, maxWidth: .infinity, maxHeight: .infinity)
            }
            .safeAreaInset(edge: .bottom) {
                if result.packetLimitReached {
                    Text("This process produced more traffic than is analysed here; only the first \(result.packetCount) packets are shown. The saved capture file contains everything.")
                        .font(.caption).foregroundStyle(.orange).padding(8)
                }
            }
        }
    }

    private var footer: some View {
        HStack {
            if case .done(let result) = phase {
                Button("Copy Summary") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(result.plainText, forType: .string)
                }
                if let file = result.captureFile {
                    Button("Save Capture File…") { save(file) }
                        .help("Saves this process's packets in pcap-ng format, for Wireshark or tcpdump")
                }
            }
            Spacer()
            Button("Close") { dismiss() }.keyboardShortcut(.cancelAction)
            switch phase {
            case .idle:
                Button("Start Recording") { start() }.keyboardShortcut(.defaultAction)
            case .recording:
                EmptyView()
            case .done, .failed:
                Button("Record Again") { phase = .idle }
            }
        }
    }

    // MARK: - Actions

    private func start() {
        try? FileManager.default.removeItem(at: directory)
        directory = PacketCapture.defaultDirectory()
        let stop = stopFile
        phase = .recording
        selection = nil
        Task {
            switch await model.capture(process, seconds: seconds, stopFile: stop) {
            case .success(let result): phase = .done(result)
            case .failure(let error): phase = .failed(error.message)
            }
        }
    }

    private func save(_ file: URL) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = file.lastPathComponent
        guard panel.runModal() == .OK, let destination = panel.url else { return }
        try? FileManager.default.removeItem(at: destination)
        do {
            try FileManager.default.copyItem(at: file, to: destination)
        } catch {
            model.log(.error, "Could not save the capture: \(error.localizedDescription)")
        }
    }
}

extension TrafficKind {
    var icon: String {
        switch self {
        case .http, .plaintext: "text.alignleft"
        case .dns: "magnifyingglass"
        case .tls, .quic, .ssh: "lock.fill"
        case .binary: "questionmark.square.dashed"
        case .empty: "circle.dashed"
        }
    }
    var color: Color {
        switch self {
        case .http, .plaintext: .orange      // readable by anyone on the path
        case .binary: .yellow
        default: .secondary
        }
    }
}

private struct ConversationRow: View {
    let conversation: CaptureConversation
    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: conversation.kind.icon).foregroundStyle(conversation.kind.color).frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                Text(conversation.title).lineLimit(1).truncationMode(.middle)
                Text("\(conversation.kind.label) · ↑ \(ByteFormat.size(UInt64(conversation.bytesOut))) ↓ \(ByteFormat.size(UInt64(conversation.bytesIn)))")
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
        }
        .padding(.vertical, 2)
    }
}

private struct ConversationDetail: View {
    let conversation: CaptureConversation
    private var c: CaptureConversation { conversation }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 4) {
                    InfoRow(label: "Remote", value: c.title)
                    if c.remoteName != nil { InfoRow(label: "Address", value: c.remoteAddress) }
                    InfoRow(label: "Local", value: "\(c.proto) \(c.localAddress)")
                    InfoRow(label: "Content", value: c.kind.label, flag: c.kind == .http || c.kind == .plaintext ? .low : nil)
                    InfoRow(label: "Sent", value: "\(ByteFormat.size(UInt64(c.bytesOut))) in \(c.packetsOut) packets")
                    InfoRow(label: "Received", value: "\(ByteFormat.size(UInt64(c.bytesIn))) in \(c.packetsIn) packets")
                    InfoRow(label: "Active", value: String(format: "%.1f s", c.lastSeen - c.firstSeen))
                    ForEach(c.httpRequests, id: \.self) { InfoRow(label: "Request", value: $0) }
                    ForEach(c.dnsQueries, id: \.self) { InfoRow(label: "Lookup", value: $0) }
                }

                if c.kind.isEncrypted {
                    Label("The content is encrypted and cannot be read. Only the endpoint, timing and volume are visible.",
                          systemImage: "lock")
                        .font(.callout).foregroundStyle(.secondary)
                } else if c.segments.isEmpty {
                    Text("No data was exchanged, only connection set-up.").font(.callout).foregroundStyle(.secondary)
                } else {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("Content").font(.headline)
                            Spacer()
                            Label("sent", systemImage: "arrow.up").foregroundStyle(.blue)
                            Label("received", systemImage: "arrow.down").foregroundStyle(.green)
                        }
                        .font(.caption)
                        if c.kind == .binary {
                            Text("Not recognisable as text. Bytes that are not printable are shown as “·”.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        LazyVStack(alignment: .leading, spacing: 6) {
                            ForEach(c.segments) { SegmentView(segment: $0) }
                        }
                        if c.segmentsTruncated {
                            Text("Only the beginning of this connection is shown.").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .id(c.id)
    }
}

private struct SegmentView: View {
    let segment: CaptureSegment
    private static let displayLimit = 6000

    var body: some View {
        let text = segment.text
        HStack(alignment: .top, spacing: 6) {
            Image(systemName: segment.outgoing ? "arrow.up" : "arrow.down")
                .foregroundStyle(segment.outgoing ? .blue : .green)
                .font(.caption)
                .frame(width: 12)
            Text(text.count > Self.displayLimit ? String(text.prefix(Self.displayLimit)) + "\n… (\(segment.data.count) bytes)" : text)
                .font(.caption.monospaced())
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(6)
        .background((segment.outgoing ? Color.blue : Color.green).opacity(0.07), in: RoundedRectangle(cornerRadius: 5))
    }
}
