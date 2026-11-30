import Foundation

public enum LedgerList: String, Codable, Sendable, CaseIterable, Identifiable {
    case whitelist, greylist, blacklist
    public var id: String { rawValue }
    public var title: String {
        switch self {
        case .whitelist: "Whitelist"
        case .greylist: "Greylist"
        case .blacklist: "Blacklist"
        }
    }
    public var disposition: Disposition {
        switch self {
        case .whitelist: .whitelisted
        case .greylist: .greylisted
        case .blacklist: .blacklisted
        }
    }
}

public struct LedgerEvent: Codable, Sendable, Hashable, Identifiable {
    public var id = UUID()
    public var date: Date
    public var action: String

    public init(date: Date = Date(), action: String) {
        self.date = date
        self.action = action
    }
}

public struct LedgerEntry: Codable, Sendable, Hashable, Identifiable {
    public var id: UUID
    public var list: LedgerList
    public var identityKey: String
    public var identityDescription: String
    public var name: String
    public var path: String?
    public var sha256: String?
    public var signingIdentifier: String?
    public var teamID: String?
    public var signingStatus: SigningStatus
    public var firstSeen: Date
    public var updatedAt: Date
    public var lastScore: Int
    public var reasons: [String]
    public var note: String
    public var history: [LedgerEvent]
    /// Where the binary was moved to, if it was quarantined.
    public var quarantinedPath: String?

    public init(process: MonitoredProcess, list: LedgerList, note: String = "", action: String) {
        let r = process.record
        id = UUID()
        self.list = list
        identityKey = process.identity.key
        identityDescription = process.identity.description
        name = r.name
        path = r.path
        sha256 = r.sha256
        signingIdentifier = r.signing.identifier
        teamID = r.signing.teamID
        signingStatus = r.signing.status
        firstSeen = Date()
        updatedAt = Date()
        lastScore = process.assessment.score
        reasons = process.assessment.findings.filter { $0.weight > 0 }.map(\.title)
        self.note = note
        history = [LedgerEvent(action: action)]
    }
}

/// Persistent store of white / grey / black list entries, saved as JSON in Application Support.
public final class Ledger: @unchecked Sendable {
    public let fileURL: URL
    private var entries: [UUID: LedgerEntry] = [:]
    private let lock = NSLock()

    public static var defaultDirectory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent("ProcessSentinel", isDirectory: true)
    }

    public init(fileURL: URL = Ledger.defaultDirectory.appendingPathComponent("ledger.json")) {
        self.fileURL = fileURL
        load()
    }

    public var all: [LedgerEntry] {
        lock.lock(); defer { lock.unlock() }
        return Array(entries.values)
    }

    public func entries(in list: LedgerList) -> [LedgerEntry] {
        all.filter { $0.list == list }.sorted { $0.updatedAt > $1.updatedAt }
    }

    public func entry(id: UUID) -> LedgerEntry? {
        lock.lock(); defer { lock.unlock() }
        return entries[id]
    }

    /// Finds the entry for a process. Blacklist entries also match on file hash, so a known-bad
    /// binary is caught even if it was re-signed or renamed.
    public func match(_ process: MonitoredProcess) -> LedgerEntry? {
        lock.lock(); defer { lock.unlock() }
        let values = entries.values
        if let sha = process.record.sha256,
           let bad = values.first(where: { $0.list == .blacklist && $0.sha256 == sha }) {
            return bad
        }
        return values.first { $0.identityKey == process.identity.key }
    }

    /// Adds the process to a list, or moves its existing entry there.
    @discardableResult
    public func record(_ process: MonitoredProcess, in list: LedgerList, note: String? = nil, action: String) -> LedgerEntry {
        lock.lock()
        var entry: LedgerEntry
        if let existing = entries.values.first(where: { $0.identityKey == process.identity.key }) {
            entry = existing
            entry.list = list
            entry.updatedAt = Date()
            entry.lastScore = process.assessment.score
            entry.path = process.record.path ?? entry.path
            entry.sha256 = process.record.sha256 ?? entry.sha256
            entry.reasons = process.assessment.findings.filter { $0.weight > 0 }.map(\.title)
            if let note { entry.note = note }
            entry.history.append(LedgerEvent(action: action))
        } else {
            entry = LedgerEntry(process: process, list: list, note: note ?? "", action: action)
        }
        entries[entry.id] = entry
        lock.unlock()
        save()
        return entry
    }

    public func update(_ id: UUID, _ change: (inout LedgerEntry) -> Void) {
        lock.lock()
        guard var entry = entries[id] else { lock.unlock(); return }
        change(&entry)
        entry.updatedAt = Date()
        entries[id] = entry
        lock.unlock()
        save()
    }

    public func move(_ id: UUID, to list: LedgerList, action: String) {
        update(id) {
            $0.list = list
            $0.history.append(LedgerEvent(action: action))
        }
    }

    public func remove(_ id: UUID) {
        lock.lock(); entries[id] = nil; lock.unlock()
        save()
    }

    // MARK: - Persistence

    private struct FileFormat: Codable {
        var version = 1
        var entries: [LedgerEntry]
    }

    private func load() {
        guard let data = try? Data(contentsOf: fileURL) else { return }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let file = try? decoder.decode(FileFormat.self, from: data) else { return }
        entries = Dictionary(uniqueKeysWithValues: file.entries.map { ($0.id, $0) })
    }

    private func save() {
        let snapshot = all.sorted { $0.firstSeen < $1.firstSeen }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        do {
            try FileManager.default.createDirectory(at: fileURL.deletingLastPathComponent(), withIntermediateDirectories: true)
            try encoder.encode(FileFormat(entries: snapshot)).write(to: fileURL, options: .atomic)
        } catch {
            NSLog("ProcessSentinel: failed to save ledger: \(error)")
        }
    }
}
