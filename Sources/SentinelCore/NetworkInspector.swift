import Foundation

/// Collects open network sockets per process using `lsof`.
///
/// Without root, lsof only reports sockets of the current user's processes. `elevated: true`
/// runs it once through the macOS administrator prompt so system/daemon sockets are included.
public enum NetworkInspector {
    static let arguments = ["-nP", "-i", "-w", "-F", "pcfPnT"]

    public static func snapshot(elevated: Bool = false) -> [Int32: [NetworkConnection]] {
        let output: String
        if elevated {
            let cmd = (["/usr/sbin/lsof"] + arguments).map(Shell.quote).joined(separator: " ")
            output = Shell.runAsAdmin(cmd).stdout
        } else {
            output = Shell.run("/usr/sbin/lsof", arguments, timeout: 20).stdout
        }
        return parse(output)
    }

    /// Open sockets of a single process.
    public static func connections(pid: Int32) -> [NetworkConnection] {
        let out = Shell.run("/usr/sbin/lsof", ["-nP", "-a", "-i", "-w", "-p", String(pid), "-F", "pcfPnT"]).stdout
        return parse(out)[pid] ?? []
    }

    /// Parses `lsof -F pcfPnT` output.
    public static func parse(_ output: String) -> [Int32: [NetworkConnection]] {
        var result: [Int32: [NetworkConnection]] = [:]
        var pid: Int32 = 0
        var fd = "", proto = "", name = "", state: String?

        func flush() {
            guard pid > 0, !name.isEmpty else { return }
            let parts = name.components(separatedBy: "->")
            let conn = NetworkConnection(pid: pid, fd: fd, proto: proto,
                                         localAddress: parts[0],
                                         remoteAddress: parts.count > 1 ? parts[1] : nil,
                                         state: state)
            result[pid, default: []].append(conn)
        }

        for line in output.split(whereSeparator: \.isNewline) {
            guard let tag = line.first else { continue }
            let value = String(line.dropFirst())
            switch tag {
            case "p":
                flush(); name = ""
                pid = Int32(value) ?? 0
            case "f":
                flush(); name = ""
                fd = value; proto = ""; state = nil
            case "P": proto = value
            case "n": name = value
            case "T":
                if value.hasPrefix("ST=") { state = String(value.dropFirst(3)) }
            default: break
            }
        }
        flush()
        return result
    }
}

/// Finds launchd jobs (LaunchAgents / LaunchDaemons) that start a given executable — i.e. persistence.
public final class PersistenceScanner: @unchecked Sendable {
    public static let directories: [String] = [
        NSHomeDirectory() + "/Library/LaunchAgents",
        "/Library/LaunchAgents",
        "/Library/LaunchDaemons",
    ]

    private var index: [String: [String]] = [:]
    private var builtAt: Date = .distantPast
    private let lock = NSLock()

    public init() {}

    /// Plist paths whose Program / ProgramArguments reference `path`.
    public func items(for path: String) -> [String] {
        lock.lock(); defer { lock.unlock() }
        if Date().timeIntervalSince(builtAt) > 60 { rebuild() }
        return index[path] ?? []
    }

    private func rebuild() {
        var newIndex: [String: [String]] = [:]
        let fm = FileManager.default
        for dir in Self.directories {
            guard let files = try? fm.contentsOfDirectory(atPath: dir) else { continue }
            for file in files where file.hasSuffix(".plist") {
                let plistPath = dir + "/" + file
                for target in Self.referencedPaths(plistPath) {
                    newIndex[target, default: []].append(plistPath)
                }
            }
        }
        index = newIndex
        builtAt = Date()
    }

    static func referencedPaths(_ plistPath: String) -> [String] {
        guard let data = FileManager.default.contents(atPath: plistPath),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        else { return [] }
        var paths: [String] = []
        if let program = plist["Program"] as? String { paths.append(program) }
        if let args = plist["ProgramArguments"] as? [String] {
            // Include the program and any script path handed to an interpreter.
            paths.append(contentsOf: args.filter { $0.hasPrefix("/") || $0.hasPrefix("~") })
        }
        return paths.map { ($0 as NSString).expandingTildeInPath }
    }
}
