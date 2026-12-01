import Foundation

/// Builds a full `ProcessRecord` for every running process.
public final class ProcessScanner: @unchecked Sendable {
    public let signing = SigningInspector()
    public let files = FileInspector()
    public let persistence = PersistenceScanner()

    public init() {}

    public func scan(elevatedNetwork: Bool = false) -> [ProcessRecord] {
        let sockets = NetworkInspector.snapshot(elevated: elevatedNetwork)
        let own = getpid()
        let infos = ProcessEnumerator.allPIDs().filter { $0 != own }.compactMap(ProcessEnumerator.basicInfo)
        let names = Dictionary(infos.map { ($0.pid, $0.name) }, uniquingKeysWith: { a, _ in a })

        // Signing checks and hashing dominate the cost; spread them over all cores.
        var records = [ProcessRecord?](repeating: nil, count: infos.count)
        let lock = NSLock()
        DispatchQueue.concurrentPerform(iterations: infos.count) { i in
            // Worker threads only drain their autorelease pool when the whole loop is done, so
            // without a pool per process the temporary objects of every process pile up.
            let record = autoreleasepool {
                self.record(for: infos[i], sockets: sockets[infos[i].pid] ?? [], parentName: names[infos[i].ppid])
            }
            lock.lock(); records[i] = record; lock.unlock()
        }
        return records.compactMap { $0 }
    }

    public func record(for pid: Int32) -> ProcessRecord? {
        guard let info = ProcessEnumerator.basicInfo(pid) else { return nil }
        let parent = ProcessEnumerator.basicInfo(info.ppid)?.name
        return record(for: info, sockets: NetworkInspector.connections(pid: pid), parentName: parent)
    }

    private func record(for info: ProcessEnumerator.BasicInfo, sockets: [NetworkConnection], parentName: String?) -> ProcessRecord {
        let path = ProcessEnumerator.executablePath(info.pid)
        let exists = path.map(FileInspector.exists) ?? false
        let signing = (path != nil && exists) ? signing.inspect(path: path!) : (path == nil ? .unknown : SigningInfo(status: .unknown, errorDescription: "Binary missing"))

        // Hash everything that isn't part of macOS; cached per file version so it's cheap after the first scan.
        let sha = (exists && signing.status != .applePlatform) ? path.flatMap(files.sha256) : nil
        let argv = ProcessEnumerator.argumentsAndEnvironment(info.pid)
        let injection = argv?.environment.filter {
            $0.hasPrefix("DYLD_INSERT_LIBRARIES=") || $0.hasPrefix("DYLD_LIBRARY_PATH=") || $0.hasPrefix("DYLD_FRAMEWORK_PATH=")
        } ?? []
        let quarantined = path.map { FileInspector.quarantineInfo(path: FileInspector.bundlePath(forExecutable: $0) ?? $0) != nil } ?? false

        return ProcessRecord(
            pid: info.pid, ppid: info.ppid, uid: info.uid, user: ProcessEnumerator.userName(info.uid),
            name: info.name, path: path, startTime: info.startTime,
            arguments: argv?.arguments ?? [], injectionVariables: injection,
            signing: signing, sha256: sha, binaryExists: exists, isQuarantined: quarantined,
            connections: sockets, persistenceItems: path.map(persistence.items) ?? [],
            parentName: parentName)
    }
}
