import Foundation

public struct ReportItem: Sendable, Hashable, Identifiable {
    public var id = UUID()
    public var label: String
    public var value: String
    public var flag: Severity?

    public init(_ label: String, _ value: String, flag: Severity? = nil) {
        self.label = label
        self.value = value
        self.flag = flag
    }
}

public struct ReportSection: Sendable, Hashable, Identifiable {
    public var id: String { title }
    public var title: String
    public var items: [ReportItem]
}

public enum Recommendation: String, Sendable {
    case likelySafe = "Likely safe"
    case review = "Needs manual review"
    case likelyMalicious = "Likely malicious"
}

public struct AnalysisReport: Sendable, Identifiable {
    public var id = UUID()
    public var pid: Int32
    public var name: String
    public var generatedAt = Date()
    public var sections: [ReportSection]
    public var findings: [Finding]
    public var score: Int
    public var recommendation: Recommendation
    public var sha256: String?

    public var plainText: String {
        var lines = ["Process Sentinel analysis — \(name) (pid \(pid))", "Generated: \(generatedAt)",
                     "Score: \(score)/100 — \(recommendation.rawValue)", ""]
        lines.append("FINDINGS")
        lines += findings.map { "  [\($0.severity.label)] +\($0.weight) \($0.title): \($0.detail)" }
        for s in sections {
            lines.append("")
            lines.append(s.title.uppercased())
            lines += s.items.map { "  \($0.flag.map { "[\($0.label)] " } ?? "")\($0.label): \($0.value)" }
        }
        return lines.joined(separator: "\n")
    }
}

/// In-depth examination of one process, used to decide whether a greylisted process is safe or malicious.
public struct DeepAnalyzer: Sendable {
    let engine: SentinelEngine
    public init(engine: SentinelEngine) { self.engine = engine }

    static let riskyEntitlements: [String: String] = [
        "com.apple.security.cs.allow-dyld-environment-variables": "Allows DYLD injection",
        "com.apple.security.cs.disable-library-validation": "Loads unsigned/foreign libraries",
        "com.apple.security.cs.allow-unsigned-executable-memory": "Unsigned executable memory",
        "com.apple.security.cs.debugger": "Can debug other processes",
        "com.apple.security.get-task-allow": "Debuggable (development build)",
        "com.apple.security.cs.disable-executable-page-protection": "Disables W^X protection",
    ]

    public func analyze(pid: Int32) async -> AnalysisReport? {
        await withCheckedContinuation { c in
            DispatchQueue.global(qos: .userInitiated).async { c.resume(returning: self.analyzeSync(pid: pid)) }
        }
    }

    public func analyzeSync(pid: Int32) -> AnalysisReport? {
        guard let mp = engine.refresh(pid: pid) else { return nil }
        let r = mp.record
        var sections: [ReportSection] = []
        var extra: [Finding] = []
        let signing = engine.scanner.signing

        // Executable
        var exe: [ReportItem] = [ReportItem("Path", r.path ?? "unavailable", flag: r.path == nil ? .low : nil)]
        if let path = r.path {
            let attrs = try? FileManager.default.attributesOfItem(atPath: path)
            exe.append(ReportItem("Exists on disk", r.binaryExists ? "Yes" : "NO — deleted after launch", flag: r.binaryExists ? nil : .critical))
            if let size = attrs?[.size] as? NSNumber { exe.append(ReportItem("Size", ByteCountFormatter.string(fromByteCount: size.int64Value, countStyle: .file))) }
            if let c = attrs?[.creationDate] as? Date { exe.append(ReportItem("Created", c.formatted())) }
            if let m = attrs?[.modificationDate] as? Date { exe.append(ReportItem("Modified", m.formatted())) }
            if let owner = attrs?[.ownerAccountName] as? String { exe.append(ReportItem("Owner", owner)) }
            if let perms = attrs?[.posixPermissions] as? NSNumber {
                let world = perms.intValue & 0o002 != 0
                exe.append(ReportItem("Permissions", String(perms.intValue, radix: 8), flag: world ? .high : nil))
                if world { extra.append(Finding(code: "deep.worldWritable", title: "World-writable executable", detail: "Any user can replace this binary.", weight: 15, severity: .high)) }
            }
            let sha = r.sha256 ?? engine.scanner.files.sha256(path: path)
            exe.append(ReportItem("SHA-256", sha ?? "n/a"))
            let target = FileInspector.bundlePath(forExecutable: path) ?? path
            if let q = FileInspector.quarantineInfo(path: target) { exe.append(ReportItem("Quarantine flag", q)) }
            let froms = FileInspector.whereFroms(path: target)
            if !froms.isEmpty { exe.append(ReportItem("Downloaded from", froms.joined(separator: "\n"))) }
        }
        sections.append(ReportSection(title: "Executable", items: exe))

        // Code signature (thorough)
        var sig: [ReportItem] = []
        if let path = r.path, r.binaryExists {
            let full = signing.inspectThoroughly(path: path)
            sig.append(ReportItem("Full validation", full.status == .invalid ? "FAILED: \(full.errorDescription ?? "")" : "\(full.status.label) — valid",
                                  flag: full.status == .invalid ? .critical : nil))
            if full.status == .invalid && r.signing.status != .invalid {
                extra.append(Finding(code: "deep.resources", title: "Bundle contents modified",
                                     detail: "The main binary validates but the bundle's resources do not: \(full.errorDescription ?? "")", weight: 30, severity: .high))
            }
            let running = signing.validateRunningCode(pid: pid)
            if r.signing.status != .unsigned {
                sig.append(ReportItem("Running code", running.message, flag: running.valid ? nil : .high))
            }
            sig.append(ReportItem("Identifier", r.signing.identifier ?? "—"))
            sig.append(ReportItem("Team ID", r.signing.teamID ?? "—"))
            if let vendor = engine.vendors.vendorName(teamID: r.signing.teamID) { sig.append(ReportItem("Known vendor", vendor)) }
            let details = signing.signingDetails(path: path)
            if !details.certificates.isEmpty { sig.append(ReportItem("Certificate chain", details.certificates.joined(separator: " → "))) }
            sig.append(ReportItem("Hardened runtime", r.signing.hardenedRuntime ? "Yes" : "No"))
            if r.signing.status == .developerID {
                let notarized = signing.isNotarized(path: path)
                sig.append(ReportItem("Notarized by Apple", notarized ? "Yes" : "No", flag: notarized ? nil : .medium))
                if !notarized { extra.append(Finding(code: "deep.notNotarized", title: "Not notarized", detail: "Apple has not scanned this Developer ID binary.", weight: 10, severity: .medium)) }
            }
            for (key, value) in details.entitlements where Self.riskyEntitlements[key] != nil {
                if (value as? Bool) == true {
                    sig.append(ReportItem("Entitlement", "\(key) — \(Self.riskyEntitlements[key]!)", flag: .low))
                }
            }
        } else {
            sig.append(ReportItem("Status", r.signing.status.label, flag: .medium))
        }
        sections.append(ReportSection(title: "Code signature", items: sig))

        // Process lineage and launch details
        var proc: [ReportItem] = [
            ReportItem("PID", String(r.pid)),
            ReportItem("User", "\(r.user) (uid \(r.uid))", flag: r.uid == 0 ? .info : nil),
            ReportItem("Started", r.startTime?.formatted() ?? "—"),
            ReportItem("Parent chain", parentChain(of: r.pid)),
        ]
        if !r.arguments.isEmpty { proc.append(ReportItem("Arguments", r.arguments.joined(separator: " "))) }
        if !r.injectionVariables.isEmpty { proc.append(ReportItem("Injection env", r.injectionVariables.joined(separator: "\n"), flag: .high)) }
        let children = ProcessEnumerator.allPIDs().compactMap(ProcessEnumerator.basicInfo).filter { $0.ppid == pid }
        if !children.isEmpty { proc.append(ReportItem("Child processes", children.map { "\($0.name) (\($0.pid))" }.joined(separator: ", "))) }
        sections.append(ReportSection(title: "Process", items: proc))

        // Network
        let net = r.connections.map { c -> ReportItem in
            let dir = c.isListening ? "LISTEN \(c.localAddress)" : "\(c.localAddress) → \(c.remoteAddress ?? "?")"
            let flag: Severity? = c.isExposed ? .medium : (c.hasExternalPeer ? .low : nil)
            return ReportItem("\(c.proto) fd \(c.fd)", "\(dir) \(c.state ?? "")", flag: flag)
        }
        sections.append(ReportSection(title: "Network (\(r.connections.count))",
                                      items: net.isEmpty ? [ReportItem("Sockets", "No open network sockets visible")] : net))

        // Open files and loaded libraries
        let (written, libraries) = openFiles(pid: pid)
        var fileItems = written.prefix(40).map { path -> ReportItem in
            let odd = path.contains("/.") || path.hasPrefix("/tmp") || path.hasPrefix("/private/tmp") || path.hasPrefix("/Users/Shared")
            return ReportItem("Open for writing", path, flag: odd ? .medium : nil)
        }
        if written.count > 40 { fileItems.append(ReportItem("…", "\(written.count - 40) more")) }
        if fileItems.isEmpty { fileItems = [ReportItem("Open for writing", "None (or not visible without admin rights)")] }
        if written.contains(where: { $0.contains("/.") || $0.hasPrefix("/private/tmp") }) {
            extra.append(Finding(code: "deep.hiddenWrites", title: "Writes to hidden or temp files", detail: "Possible staging of collected data.", weight: 10, severity: .medium))
        }
        sections.append(ReportSection(title: "Data storage", items: fileItems))

        var libItems: [ReportItem] = []
        for lib in libraries.prefix(60) {
            let info = signing.inspect(path: lib)
            let bad = info.status == .unsigned || info.status == .adHoc || info.status == .invalid
            libItems.append(ReportItem(info.status.label, lib, flag: bad ? .high : nil))
            if bad && r.signing.status != .unsigned && r.signing.status != .adHoc {
                extra.append(Finding(code: "deep.lib:\(lib)", title: "Loads an unsigned library", detail: lib, weight: 20, severity: .high))
            }
        }
        sections.append(ReportSection(title: "Third-party libraries (\(libraries.count))",
                                      items: libItems.isEmpty ? [ReportItem("Libraries", "Only system libraries loaded")] : libItems))

        // Persistence
        let persist = r.persistenceItems.map { plist -> ReportItem in
            ReportItem("launchd job", plist, flag: plist.hasPrefix(NSHomeDirectory()) ? .low : nil)
        }
        sections.append(ReportSection(title: "Persistence", items: persist.isEmpty ? [ReportItem("Launch items", "None found")] : persist))

        let findings = (mp.assessment.findings + extra).sorted { ($0.severity, $0.weight) > ($1.severity, $1.weight) }
        let score = min(100, mp.assessment.score + extra.reduce(0) { $0 + $1.weight })
        let rec: Recommendation = findings.contains { $0.severity == .critical } || score >= 60 ? .likelyMalicious
            : score < 20 ? .likelySafe : .review

        return AnalysisReport(pid: pid, name: r.name, sections: sections, findings: findings,
                              score: score, recommendation: rec, sha256: r.sha256)
    }

    private func parentChain(of pid: Int32) -> String {
        var chain: [String] = []
        var current = pid
        var guardCount = 0
        while let info = ProcessEnumerator.basicInfo(current), guardCount < 20 {
            chain.append("\(info.name) (\(info.pid))")
            if info.ppid <= 0 || info.ppid == current { break }
            current = info.ppid
            guardCount += 1
        }
        return chain.joined(separator: " ← ")
    }

    /// Files opened for writing and non-system dynamic libraries mapped into the process.
    private func openFiles(pid: Int32) -> (written: [String], libraries: [String]) {
        let out = Shell.run("/usr/sbin/lsof", ["-nP", "-w", "-p", String(pid), "-F", "ftan"]).stdout
        var written: [String] = [], libs: [String] = []
        var fd = "", type = "", access = ""
        for line in out.split(whereSeparator: \.isNewline) {
            guard let tag = line.first else { continue }
            let v = String(line.dropFirst())
            switch tag {
            case "f": fd = v; type = ""; access = ""
            case "t": type = v
            case "a": access = v
            case "n":
                guard type == "REG" else { continue }
                if fd == "txt" {
                    let system = v.hasPrefix("/System/") || v.hasPrefix("/usr/lib/") || v.hasPrefix("/Library/Apple/")
                        || v.hasPrefix("/private/var/db/") || v.hasPrefix("/Library/Preferences/")
                    let isLib = v.hasSuffix(".dylib") || v.contains(".framework/") || v.hasSuffix(".so") || v.contains(".bundle/")
                    if !system && isLib { libs.append(v) }
                } else if access == "w" || access == "u" {
                    if !v.hasPrefix("/dev/") { written.append(v) }
                }
            default: break
            }
        }
        return (Array(Set(written)).sorted(), Array(Set(libs)).sorted())
    }
}
