import Foundation

/// Heuristic scoring of a process. Pure function of its inputs so it is easy to test and tune.
///
/// Each heuristic adds a weighted `Finding`. Network-related weights are scaled by how much the
/// signer is trusted: an Apple or known-vendor binary listening on a port is normal; an unsigned
/// binary in a hidden folder doing the same is not.
public struct RiskEngine: Sendable {
    public enum TrustTier: Int, Sendable { case apple, knownVendor, identified, untrusted }

    public var vendors: TrustedVendors
    public init(vendors: TrustedVendors = TrustedVendors()) { self.vendors = vendors }

    // Well-known macOS process names that malware likes to impersonate.
    static let protectedNames: Set<String> = [
        "launchd", "kernel_task", "WindowServer", "loginwindow", "mds", "mds_stores", "mdworker",
        "mdworker_shared", "trustd", "securityd", "syspolicyd", "softwareupdated", "cfprefsd",
        "coreaudiod", "Finder", "Dock", "SystemUIServer", "sharingd", "bluetoothd", "airportd",
        "configd", "distnoted", "notifyd", "opendirectoryd", "powerd", "sandboxd", "tccd", "XprotectService",
        "com.apple.WebKit.Networking", "Safari", "sshd", "nsurlsessiond", "apsd", "rapportd",
    ]
    static let networkTools: Set<String> = ["nc", "ncat", "netcat", "socat", "telnet", "cryptcat", "pwncat"]
    static let shells: Set<String> = ["sh", "bash", "zsh", "dash", "ksh", "tcsh", "csh", "fish"]
    static let interpreters: Set<String> = [
        "python", "python3", "Python", "perl", "ruby", "osascript", "node", "php", "java", "tclsh", "lua", "swift",
    ]
    // Ports frequently used by RATs, reverse shells, IRC botnets and miners.
    static let notoriousPorts: Set<Int> = [1337, 31337, 4444, 4445, 5555, 6666, 6667, 6697, 12345, 27374, 3333, 14444, 9001, 9050]
    /// Average upload (bytes/s) that counts as a sustained stream: about 400 kbit/s, the low
    /// end of a video feed, held for at least `uploadMinimumWindow` seconds.
    static let sustainedUploadThreshold: Double = 50_000
    static let uploadMinimumWindow: Double = 30
    static let commonPorts: Set<Int> = [53, 80, 123, 443, 993, 995, 587, 465, 143, 5223, 5228, 8080, 8443, 3478, 3479, 5349, 19302]

    public func tier(for signing: SigningInfo) -> TrustTier {
        switch signing.status {
        case .applePlatform: return .apple
        case .appStore, .developerID:
            return vendors.vendorName(teamID: signing.teamID) != nil ? .knownVendor : .identified
        default: return .untrusted
        }
    }

    public func assess(_ p: ProcessRecord) -> RiskAssessment {
        var findings: [Finding] = []
        func add(_ code: String, _ title: String, _ detail: String, _ weight: Int, _ severity: Severity) {
            findings.append(Finding(code: code, title: title, detail: detail, weight: weight, severity: severity))
        }

        let tier = tier(for: p.signing)
        // How much network behaviour counts for this signer.
        let netFactor: Double = switch tier {
        case .apple, .knownVendor: 0
        case .identified: 0.5
        case .untrusted: 1
        }
        // Where code runs from matters less when it carries a verifiable developer identity.
        let locFactor: Double = switch tier {
        case .apple, .knownVendor: 0
        case .identified: 0.3
        case .untrusted: 1
        }
        func loc(_ code: String, _ title: String, _ detail: String, _ weight: Int, _ severity: Severity) {
            let w = Int((Double(weight) * locFactor).rounded())
            add(code, title, detail, w, w >= 15 ? severity : .info)
        }
        let path = p.path ?? ""
        let baseName = p.name

        // 1. Code signature
        switch p.signing.status {
        case .unsigned:
            add("sig.unsigned", "Unsigned executable", "The binary carries no code signature, so its origin cannot be verified.", 35, .high)
        case .adHoc:
            add("sig.adhoc", "Ad-hoc signature", "Signed without a developer identity (typical for locally built or repackaged tools).", 28, .medium)
        case .invalid:
            add("sig.invalid", "Broken code signature",
                "The signature does not validate: \(p.signing.errorDescription ?? "unknown error"). The binary may have been modified.", 45, .critical)
        case .otherSigned:
            add("sig.other", "Non-distribution certificate", "Signed with a certificate that is not Developer ID or App Store (\(p.signing.authority ?? "unknown")).", 15, .medium)
        case .developerID, .appStore:
            if let vendor = vendors.vendorName(teamID: p.signing.teamID) {
                add("sig.vendor", "Known vendor", "Signed by \(vendor) (team \(p.signing.teamID ?? "?")).", 0, .info)
            } else {
                add("sig.unknownVendor", "Unrecognised vendor",
                    "Valid \(p.signing.status.label) signature from team \(p.signing.teamID ?? "?") (\(p.signing.authority ?? "")), which is not on the known-vendor list.", 5, .low)
            }
        case .applePlatform:
            break
        case .unknown:
            if p.path == nil {
                add("sig.noPath", "Executable path unavailable", "macOS did not reveal the executable path (protected or exited process).", 5, .low)
            }
        }

        // 2. Binary deleted after launch — classic way to hide a dropper.
        if p.path != nil && !p.binaryExists {
            add("file.deleted", "Executable deleted from disk", "The process is running, but its binary no longer exists at \(path).", 40, .critical)
        }

        // 3. Suspicious locations
        if !path.isEmpty && tier != .apple {
            let home = NSHomeDirectory()
            if path.contains("/AppTranslocation/") {
                loc("loc.translocated", "Running translocated", "Launched from a quarantined download location (not moved to /Applications).", 8, .low)
            } else if ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/var/folders/", "/private/var/folders/"].contains(where: path.hasPrefix) {
                loc("loc.temp", "Runs from a temporary directory", path, 25, .high)
            }
            if path.hasPrefix(home + "/Downloads/") {
                loc("loc.downloads", "Runs from Downloads", path, 15, .medium)
            }
            if path.hasPrefix("/Users/Shared/") {
                loc("loc.shared", "Runs from /Users/Shared", "A world-writable location often used by droppers.", 20, .medium)
            }
            if path.split(separator: "/").dropLast().contains(where: { $0.hasPrefix(".") && $0 != "." && $0 != ".." }) {
                loc("loc.hidden", "Runs from a hidden directory", path, 25, .high)
            }
            if (baseName.hasPrefix(".") || (path as NSString).lastPathComponent.hasPrefix(".")) {
                loc("loc.hiddenFile", "Hidden executable", "The executable file name starts with a dot.", 20, .high)
            }
        }

        // 4. Masquerading as a system process
        if Self.protectedNames.contains(baseName) && tier != .apple && p.signing.status != .unknown {
            add("name.masquerade", "Impersonates a macOS process",
                "Named '\(baseName)' like a core macOS component, but is not signed by Apple.", 45, .critical)
        }

        // 5. Dynamic library injection
        if !p.injectionVariables.isEmpty {
            add("env.dyld", "Library injection environment",
                "Started with \(p.injectionVariables.joined(separator: ", ")).", tier == .apple ? 20 : 35, .high)
        }

        // 6. Network behaviour
        let listening = p.listeningConnections
        let exposed = listening.filter(\.isExposed)
        let external = p.externalConnections
        let isShell = Self.shells.contains(baseName)
        let isNetTool = Self.networkTools.contains(baseName)
        let isInterpreter = Self.interpreters.contains(where: { baseName.hasPrefix($0) })

        if isShell && !p.connections.isEmpty && !path.isEmpty {
            add("net.shell", "Shell with network socket",
                "A command shell holds an open network socket — a strong reverse/bind-shell indicator.", 50, .critical)
        }
        if isNetTool && !p.connections.isEmpty {
            add("net.tool", "Raw network tool active", "'\(baseName)' is piping data over the network.", 30, .high)
        }
        if isInterpreter && (!exposed.isEmpty || !external.isEmpty) {
            add("net.interpreter", "Script interpreter using the network",
                "\(baseName) has \(exposed.count) exposed listener(s) and \(external.count) external connection(s).", 15, .medium)
        }

        if !exposed.isEmpty {
            let ports = Set(exposed.compactMap(\.localPort)).sorted().map(String.init).joined(separator: ", ")
            let w = Int((22 * netFactor).rounded())
            add("net.listen", "Accepts incoming connections", "Listening on non-loopback port(s): \(ports).", w, w >= 15 ? .medium : .info)
        } else if !listening.isEmpty {
            let w = Int((5 * netFactor).rounded())
            add("net.listenLocal", "Local port listener", "Listening on loopback only.", w, .info)
        }

        if !external.isEmpty {
            let remotes = Set(external.compactMap(\.remoteAddress))
            let w = Int((12 * netFactor).rounded())
            add("net.outbound", "Outbound connections", "\(remotes.count) external endpoint(s): \(remotes.sorted().prefix(5).joined(separator: ", "))", w, w >= 10 ? .medium : .info)

            let remotePorts = Set(external.compactMap(\.remotePort))
            let notorious = remotePorts.intersection(Self.notoriousPorts)
            if !notorious.isEmpty && tier != .apple {
                add("net.badPort", "Connects to a port used by malware",
                    "Remote port(s) \(notorious.sorted().map(String.init).joined(separator: ", ")) are associated with RATs, IRC bots or miners.", 25, .high)
            } else {
                let uncommon = remotePorts.subtracting(Self.commonPorts)
                let w2 = Int((10 * netFactor).rounded())
                if !uncommon.isEmpty && w2 > 0 {
                    add("net.oddPort", "Uncommon remote ports", uncommon.sorted().prefix(8).map(String.init).joined(separator: ", "), w2, .low)
                }
            }
            if remotes.count > 25 {
                let w3 = Int((10 * netFactor).rounded())
                if w3 > 0 { add("net.fanout", "Many remote peers", "\(remotes.count) distinct remote endpoints (scanning / P2P / exfiltration?).", w3, .medium) }
            }
        }
        if exposed.contains(where: { $0.localPort.map(Self.notoriousPorts.contains) ?? false }) && tier != .apple {
            add("net.badListen", "Listens on a port used by backdoors",
                "Bound to a port commonly used by bind shells/backdoors.", 25, .high)
        }

        if let t = p.traffic, t.windowSeconds >= Self.uploadMinimumWindow, t.sustainedUploadRate >= Self.sustainedUploadThreshold {
            let w = Int((20 * netFactor).rounded())
            add("net.upload", "Sustained upload",
                "Sending about \(ByteFormat.rate(t.sustainedUploadRate)) on average over the last \(Int(t.windowSeconds)) s "
                    + "(\(ByteFormat.size(t.bytesOut)) sent, \(ByteFormat.size(t.bytesIn)) received in total).",
                w, w >= 15 ? .medium : .info)
        }

        // 7. Persistence
        if !p.persistenceItems.isEmpty && tier == .untrusted {
            add("persist.launchd", "Starts automatically", "Registered in: \(p.persistenceItems.joined(separator: ", "))", 15, .medium)
        }

        // 8. Privilege
        if p.uid == 0 && tier == .untrusted && !path.isEmpty {
            add("priv.root", "Runs as root without a trusted signature", "An untrusted binary running with full privileges.", 15, .medium)
        }

        // 9. Downloaded and never verified
        if p.isQuarantined && (p.signing.status == .unsigned || p.signing.status == .adHoc) {
            add("file.quarantine", "Downloaded, unsigned binary", "Carries the Gatekeeper quarantine flag but has no developer signature.", 10, .medium)
        }

        // Apple platform binaries: only tampering-type findings count.
        var score = findings.reduce(0) { $0 + $1.weight }
        if tier == .apple {
            let allowed: Set<String> = ["file.deleted", "env.dyld", "net.shell", "net.tool"]
            score = findings.filter { allowed.contains($0.code) }.reduce(0) { $0 + $1.weight }
        }
        findings.sort { ($0.severity, $0.weight) > ($1.severity, $1.weight) }
        return RiskAssessment(score: min(100, max(0, score)), findings: findings)
    }
}
