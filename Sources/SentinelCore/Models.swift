import Foundation

// MARK: - Code signing

public enum SigningStatus: String, Codable, Sendable, CaseIterable {
    case applePlatform      // Part of macOS, signed by Apple
    case appStore           // Distributed through the Mac App Store
    case developerID        // Signed with an Apple-issued Developer ID
    case otherSigned        // Signed, but not with a distribution certificate
    case adHoc              // Signature without any identity
    case unsigned
    case invalid            // Signature present but broken / tampered
    case unknown            // Could not be evaluated (binary missing, no permission)

    public var label: String {
        switch self {
        case .applePlatform: "Apple (macOS)"
        case .appStore: "Mac App Store"
        case .developerID: "Developer ID"
        case .otherSigned: "Signed (non-distribution)"
        case .adHoc: "Ad-hoc"
        case .unsigned: "Unsigned"
        case .invalid: "Invalid signature"
        case .unknown: "Unknown"
        }
    }
}

public struct SigningInfo: Codable, Sendable, Hashable {
    public var status: SigningStatus
    public var identifier: String?
    public var teamID: String?
    public var authority: String?
    public var hardenedRuntime: Bool
    public var errorDescription: String?

    public init(status: SigningStatus, identifier: String? = nil, teamID: String? = nil,
                authority: String? = nil, hardenedRuntime: Bool = false, errorDescription: String? = nil) {
        self.status = status
        self.identifier = identifier
        self.teamID = teamID
        self.authority = authority
        self.hardenedRuntime = hardenedRuntime
        self.errorDescription = errorDescription
    }

    public static let unknown = SigningInfo(status: .unknown)
}

// MARK: - Network

public struct NetworkConnection: Codable, Sendable, Hashable, Identifiable {
    public var id: String { "\(pid)-\(fd)-\(localAddress)-\(remoteAddress ?? "")" }
    public var pid: Int32
    public var fd: String
    public var proto: String              // TCP / UDP
    public var localAddress: String
    public var remoteAddress: String?
    public var state: String?             // LISTEN, ESTABLISHED, ...

    public init(pid: Int32, fd: String, proto: String, localAddress: String, remoteAddress: String?, state: String?) {
        self.pid = pid
        self.fd = fd
        self.proto = proto
        self.localAddress = localAddress
        self.remoteAddress = remoteAddress
        self.state = state
    }

    /// TCP socket in LISTEN state, or a UDP socket that is bound without a peer.
    public var isListening: Bool {
        if proto.uppercased() == "TCP" { return state == "LISTEN" }
        return remoteAddress == nil
    }

    /// Listening on something other than loopback, so reachable from other machines.
    public var isExposed: Bool {
        guard isListening else { return false }
        return !AddressClassifier.isLoopback(AddressClassifier.host(of: localAddress))
    }

    public var hasExternalPeer: Bool {
        guard let remote = remoteAddress else { return false }
        return AddressClassifier.isExternal(AddressClassifier.host(of: remote))
    }

    public var localPort: Int? { AddressClassifier.port(of: localAddress) }
    public var remotePort: Int? { remoteAddress.flatMap(AddressClassifier.port(of:)) }
}

// MARK: - Traffic

/// One open flow of a process with its byte counters, as measured by `TrafficMonitor`.
public struct TrafficFlow: Sendable, Hashable, Identifiable {
    public var id: String { key }
    public var key: String
    public var proto: String              // TCP / UDP
    public var localAddress: String
    public var remoteAddress: String?
    public var interface: String?
    public var bytesIn: UInt64            // lifetime of the flow
    public var bytesOut: UInt64
    public var rateIn: Double             // bytes per second over the last sample interval
    public var rateOut: Double

    public init(key: String, proto: String, localAddress: String, remoteAddress: String?, interface: String? = nil,
                bytesIn: UInt64, bytesOut: UInt64, rateIn: Double = 0, rateOut: Double = 0) {
        self.key = key
        self.proto = proto
        self.localAddress = localAddress
        self.remoteAddress = remoteAddress
        self.interface = interface
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.rateIn = rateIn
        self.rateOut = rateOut
    }
}

/// How much data a process is transferring.
public struct ProcessTraffic: Sendable, Hashable {
    /// Bytes seen on the process's flows: what its open flows had already carried when
    /// monitoring began, plus everything transferred since.
    public var bytesIn: UInt64
    public var bytesOut: UInt64
    /// Bytes per second over the last sample interval.
    public var rateIn: Double
    public var rateOut: Double
    /// Average upload to non-loopback peers, in bytes per second, over the last `windowSeconds`.
    public var sustainedUploadRate: Double
    public var windowSeconds: Double
    /// Flows that have carried data, busiest first.
    public var flows: [TrafficFlow]

    public init(bytesIn: UInt64 = 0, bytesOut: UInt64 = 0, rateIn: Double = 0, rateOut: Double = 0,
                sustainedUploadRate: Double = 0, windowSeconds: Double = 0, flows: [TrafficFlow] = []) {
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.rateIn = rateIn
        self.rateOut = rateOut
        self.sustainedUploadRate = sustainedUploadRate
        self.windowSeconds = windowSeconds
        self.flows = flows
    }
}

public enum ByteFormat {
    /// "0 B", "840 B", "12 KB", "3.4 MB", "1.25 GB" (decimal units, like Activity Monitor).
    public static func size(_ bytes: UInt64) -> String {
        let b = Double(bytes)
        switch b {
        case ..<1000: return "\(bytes) B"
        case ..<1e6: return String(format: "%.0f KB", b / 1e3)
        case ..<1e9: return String(format: "%.1f MB", b / 1e6)
        default: return String(format: "%.2f GB", b / 1e9)
        }
    }

    public static func rate(_ bytesPerSecond: Double) -> String {
        size(UInt64(max(0, bytesPerSecond).rounded())) + "/s"
    }
}

// MARK: - Process

public struct ProcessRecord: Identifiable, Sendable, Hashable {
    public var id: Int32 { pid }
    public var pid: Int32
    public var ppid: Int32
    public var uid: UInt32
    public var user: String
    public var name: String
    public var path: String?
    public var startTime: Date?
    public var arguments: [String]
    /// DYLD_* variables found in the process environment (only readable for own-user processes).
    public var injectionVariables: [String]
    public var signing: SigningInfo
    public var sha256: String?
    public var binaryExists: Bool
    public var isQuarantined: Bool
    public var connections: [NetworkConnection]
    public var persistenceItems: [String]
    public var parentName: String?
    /// Live traffic measurement; nil until the traffic monitor has seen the process.
    public var traffic: ProcessTraffic?

    public init(pid: Int32, ppid: Int32 = 1, uid: UInt32 = 501, user: String = "user", name: String,
                path: String?, startTime: Date? = nil, arguments: [String] = [], injectionVariables: [String] = [],
                signing: SigningInfo = .unknown, sha256: String? = nil, binaryExists: Bool = true,
                isQuarantined: Bool = false, connections: [NetworkConnection] = [], persistenceItems: [String] = [],
                parentName: String? = nil, traffic: ProcessTraffic? = nil) {
        self.pid = pid
        self.ppid = ppid
        self.uid = uid
        self.user = user
        self.name = name
        self.path = path
        self.startTime = startTime
        self.arguments = arguments
        self.injectionVariables = injectionVariables
        self.signing = signing
        self.sha256 = sha256
        self.binaryExists = binaryExists
        self.isQuarantined = isQuarantined
        self.connections = connections
        self.persistenceItems = persistenceItems
        self.parentName = parentName
        self.traffic = traffic
    }

    public var listeningConnections: [NetworkConnection] { connections.filter(\.isListening) }
    public var externalConnections: [NetworkConnection] { connections.filter(\.hasExternalPeer) }
}

// MARK: - Risk

public enum Severity: Int, Codable, Sendable, Comparable, CaseIterable {
    case info = 0, low, medium, high, critical
    public static func < (a: Severity, b: Severity) -> Bool { a.rawValue < b.rawValue }

    public var label: String {
        switch self {
        case .info: "Info"
        case .low: "Low"
        case .medium: "Medium"
        case .high: "High"
        case .critical: "Critical"
        }
    }
}

public struct Finding: Codable, Sendable, Hashable, Identifiable {
    public var id: String { code }
    public var code: String
    public var title: String
    public var detail: String
    public var weight: Int
    public var severity: Severity

    public init(code: String, title: String, detail: String, weight: Int, severity: Severity) {
        self.code = code
        self.title = title
        self.detail = detail
        self.weight = weight
        self.severity = severity
    }
}

public enum RiskLevel: String, Codable, Sendable, Comparable {
    case low, medium, high
    private var rank: Int { self == .low ? 0 : self == .medium ? 1 : 2 }
    public static func < (a: RiskLevel, b: RiskLevel) -> Bool { a.rank < b.rank }

    public init(score: Int) {
        switch score {
        case ..<20: self = .low
        case ..<45: self = .medium
        default: self = .high
        }
    }
}

public struct RiskAssessment: Codable, Sendable, Hashable {
    public var score: Int
    public var findings: [Finding]
    public var level: RiskLevel { RiskLevel(score: score) }

    public init(score: Int, findings: [Finding]) {
        self.score = score
        self.findings = findings
    }
}

// MARK: - Classification

/// Stable identity used to match a process against the ledger across restarts and updates.
public struct ProcessIdentity: Codable, Sendable, Hashable {
    public var key: String
    public var description: String

    public init(key: String, description: String) {
        self.key = key
        self.description = description
    }

    public static func of(_ r: ProcessRecord) -> ProcessIdentity {
        let s = r.signing
        switch s.status {
        case .applePlatform:
            if let id = s.identifier { return .init(key: "apple:\(id)", description: "Apple: \(id)") }
        case .appStore, .developerID, .otherSigned:
            if let team = s.teamID, let id = s.identifier {
                return .init(key: "team:\(team):\(id)", description: "Team \(team) · \(id)")
            }
        default:
            break
        }
        if let sha = r.sha256 { return .init(key: "sha256:\(sha)", description: "SHA-256 \(sha.prefix(16))…") }
        if let path = r.path { return .init(key: "path:\(path)", description: path) }
        return .init(key: "name:\(r.name)", description: "Name \(r.name)")
    }
}

public enum Disposition: String, Codable, Sendable {
    case normal        // Not in any list and below the suspicion threshold
    case whitelisted
    case greylisted
    case blacklisted

    public var label: String {
        switch self {
        case .normal: "Normal"
        case .whitelisted: "Safe"
        case .greylisted: "Suspicious"
        case .blacklisted: "Malicious"
        }
    }
}

public struct MonitoredProcess: Identifiable, Sendable, Hashable {
    public var id: Int32 { record.pid }
    public var record: ProcessRecord
    public var assessment: RiskAssessment
    public var identity: ProcessIdentity
    public var disposition: Disposition
    public var ledgerEntryID: UUID?

    public init(record: ProcessRecord, assessment: RiskAssessment, identity: ProcessIdentity,
                disposition: Disposition, ledgerEntryID: UUID? = nil) {
        self.record = record
        self.assessment = assessment
        self.identity = identity
        self.disposition = disposition
        self.ledgerEntryID = ledgerEntryID
    }

    // Sortable conveniences for tables
    public var name: String { record.name }
    public var pid: Int32 { record.pid }
    public var user: String { record.user }
    public var score: Int { assessment.score }
    public var signer: String { record.signing.status.label }
    public var connectionCount: Int { record.connections.count }
    public var uploadRate: Double { record.traffic?.rateOut ?? 0 }
    public var downloadRate: Double { record.traffic?.rateIn ?? 0 }
    public var dispositionRank: Int {
        switch disposition {
        case .blacklisted: 3
        case .greylisted: 2
        case .normal: 1
        case .whitelisted: 0
        }
    }
}
