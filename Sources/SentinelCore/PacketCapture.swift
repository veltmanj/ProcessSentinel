import Foundation

// MARK: - Model

/// One captured IP packet, decoded down to its TCP/UDP payload.
public struct CapturedPacket: Sendable, Hashable {
    public enum Direction: String, Sendable { case incoming, outgoing, unknown }

    public var time: Double
    public var interface: String
    public var pid: Int32?
    public var effectivePID: Int32?
    public var direction: Direction
    public var proto: String              // TCP / UDP / other
    public var sourceHost: String
    public var sourcePort: Int?
    public var destinationHost: String
    public var destinationPort: Int?
    public var tcpSequence: UInt32?
    public var payload: Data

    public func belongs(to pid: Int32) -> Bool { self.pid == pid || effectivePID == pid }
}

/// What a conversation carries, as far as can be told from the outside.
public enum TrafficKind: String, Sendable, Codable {
    case http, plaintext, dns, tls, quic, ssh, binary, empty

    public var label: String {
        switch self {
        case .http: "HTTP (unencrypted)"
        case .plaintext: "Plain text (unencrypted)"
        case .dns: "DNS"
        case .tls: "Encrypted (TLS)"
        case .quic: "Encrypted (QUIC)"
        case .ssh: "Encrypted (SSH)"
        case .binary: "Binary (encrypted or compressed)"
        case .empty: "No data"
        }
    }

    /// Whether the captured bytes can be read as content.
    public var isReadable: Bool { self == .http || self == .plaintext || self == .dns }
    public var isEncrypted: Bool { self == .tls || self == .quic || self == .ssh }
}

/// A piece of payload in the order it crossed the wire.
public struct CaptureSegment: Sendable, Hashable, Identifiable {
    public var id: Int
    public var time: Double
    public var outgoing: Bool
    public var data: Data

    /// Printable rendering: ASCII stays, everything else becomes "·".
    public var text: String { PacketCapture.printable(data) }
}

/// All packets between the process and one remote endpoint.
public struct CaptureConversation: Sendable, Hashable, Identifiable {
    public var id: String { "\(proto) \(localAddress) \(remoteAddress)" }
    public var proto: String
    public var localAddress: String
    public var remoteAddress: String
    public var remoteHost: String
    public var remotePort: Int?
    /// Host name from the TLS handshake, the HTTP Host header or a DNS answer seen during the capture.
    public var remoteName: String?
    public var kind: TrafficKind
    public var bytesOut: Int
    public var bytesIn: Int
    public var packetsOut: Int
    public var packetsIn: Int
    public var firstSeen: Double
    public var lastSeen: Double
    public var httpRequests: [String]
    public var dnsQueries: [String]
    public var segments: [CaptureSegment]
    /// True when `segments` holds only the beginning of the conversation.
    public var segmentsTruncated: Bool

    public var title: String {
        let port = remotePort.map { ":\($0)" } ?? ""
        return (remoteName ?? remoteHost) + port
    }
}

public struct CaptureResult: Sendable, Hashable {
    public var pid: Int32
    public var name: String
    public var startedAt: Date
    public var seconds: Int
    public var conversations: [CaptureConversation]
    public var packetCount: Int
    /// True when more packets matched than were analysed.
    public var packetLimitReached: Bool
    /// The process's packets in pcap-ng format, for Wireshark. Nil when nothing was captured.
    public var captureFile: URL?

    public var bytesOut: Int { conversations.reduce(0) { $0 + $1.bytesOut } }
    public var bytesIn: Int { conversations.reduce(0) { $0 + $1.bytesIn } }

    public var plainText: String {
        let when = seconds > 0 ? " — \(seconds) s from \(startedAt.formatted(date: .abbreviated, time: .standard))" : ""
        var lines = ["Capture of \(name) (pid \(pid))\(when)",
                     "\(conversations.count) conversation(s), \(packetCount) packets, "
                         + "\(ByteFormat.size(UInt64(bytesOut))) sent, \(ByteFormat.size(UInt64(bytesIn))) received", ""]
        for c in conversations {
            lines.append("\(c.proto) \(c.title)  [\(c.kind.label)]  ↑ \(ByteFormat.size(UInt64(c.bytesOut)))  ↓ \(ByteFormat.size(UInt64(c.bytesIn)))")
            if c.remoteName != nil { lines.append("    address: \(c.remoteAddress)") }
            for r in c.httpRequests { lines.append("    request: \(r)") }
            for q in c.dnsQueries { lines.append("    lookup: \(q)") }
            if c.kind.isReadable || c.kind == .binary {
                for s in c.segments {
                    let arrow = s.outgoing ? "→" : "←"
                    for line in s.text.split(whereSeparator: \.isNewline).prefix(40) { lines.append("    \(arrow) \(line)") }
                }
                if c.segmentsTruncated { lines.append("    … (truncated)") }
            }
        }
        return lines.joined(separator: "\n")
    }
}

public enum CaptureError: Error, Sendable, Equatable {
    case cancelled
    case failed(String)

    public var message: String {
        switch self {
        case .cancelled: "The capture was cancelled at the administrator prompt."
        case .failed(let reason): reason
        }
    }
}

// MARK: - Capture

/// Records the network packets of one process with `tcpdump` and decodes what can be decoded.
///
/// Capturing needs root, so the recording runs once through the macOS administrator prompt.
/// macOS labels packets with their process, but leaves the label off many outgoing packets, so
/// filtering by process ID while recording loses most of what a process sends. Instead the
/// recording takes everything for the requested time; afterwards the labelled packets identify
/// the process's sockets, and every packet on those sockets is kept. The unfiltered recording
/// is deleted as soon as that is done.
public enum PacketCapture {
    static let tcpdump = "/usr/sbin/tcpdump"
    /// Upper bound on packets recorded (all processes) and on packets analysed (one process).
    static let recordLimit = 400_000
    static let analysisLimit = 30_000
    static let endpointLimit = 300
    static let segmentLimit = 400
    static let segmentByteLimit = 256 * 1024

    public static func defaultDirectory() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("ProcessSentinel-capture-\(UUID().uuidString)", isDirectory: true)
    }

    /// Shell command (run as root) that records for `seconds`, or until `stopFile` appears.
    static func recordCommand(rawFile: String, logFile: String, stopFile: String, seconds: Int, owner: uid_t) -> String {
        let q = Shell.quote
        // -U writes each packet through immediately: tcpdump does not exit promptly on SIGTERM
        // while reading from pktap, so it is killed, and the file must be complete at that point.
        return """
        umask 077; \(tcpdump) -i pktap,all -U -s 0 -c \(recordLimit) -w \(q(rawFile)) 2>\(q(logFile)) & T=$!; \
        i=0; while [ $i -lt \(seconds) ] && [ ! -e \(q(stopFile)) ] && kill -0 $T 2>/dev/null; do sleep 1; i=$((i+1)); done; \
        kill -TERM $T 2>/dev/null; sleep 1; kill -KILL $T 2>/dev/null; wait $T 2>/dev/null; \
        chown \(owner) \(q(rawFile)) \(q(logFile)); echo "recorded $i"
        """
    }

    /// Records for up to `seconds` and analyses the traffic of `pid`. Blocks until done.
    /// Creating a file at `stopFile` ends the recording early.
    public static func run(pid: Int32, name: String, seconds: Int, directory: URL = defaultDirectory(),
                           stopFile: URL? = nil) -> Result<CaptureResult, CaptureError> {
        let fm = FileManager.default
        do {
            try fm.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        } catch {
            return .failure(.failed("Could not create \(directory.path): \(error.localizedDescription)"))
        }
        let raw = directory.appendingPathComponent("all.pcapng")
        let log = directory.appendingPathComponent("tcpdump.log")
        let stop = stopFile ?? directory.appendingPathComponent("stop")
        defer {
            try? fm.removeItem(at: raw)
            try? fm.removeItem(at: log)
            try? fm.removeItem(at: stop)
        }

        let started = Date()
        let command = recordCommand(rawFile: raw.path, logFile: log.path, stopFile: stop.path,
                                    seconds: max(1, seconds), owner: getuid())
        let outcome = Shell.runAsAdmin(command)
        guard outcome.succeeded else {
            if outcome.stderr.contains("-128") { return .failure(.cancelled) }
            return .failure(.failed(outcome.stderr.trimmingCharacters(in: .whitespacesAndNewlines)))
        }
        guard fm.fileExists(atPath: raw.path) else {
            let reason = (try? String(contentsOf: log, encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines)
            return .failure(.failed(reason.flatMap { $0.isEmpty ? nil : $0 } ?? "tcpdump did not produce a capture file."))
        }

        let kept = directory.appendingPathComponent("\(name.replacingOccurrences(of: "/", with: "_"))-\(pid).pcapng")
        var result = analyze(rawFile: raw, pid: pid, filteredFile: kept)
        result.name = name
        result.startedAt = started
        // The command reports how long it actually recorded (less than asked when stopped early).
        let recorded = outcome.stdout.components(separatedBy: "recorded ").last
            .flatMap { Int($0.trimmingCharacters(in: .whitespacesAndNewlines)) }
        result.seconds = max(1, recorded ?? seconds)
        return .success(result)
    }

    /// Extracts and decodes the traffic of `pid` from a recording of all traffic.
    /// When `filteredFile` is given, the process's packets are also written there in pcap-ng format.
    public static func analyze(rawFile: URL, pid: Int32, filteredFile: URL? = nil) -> CaptureResult {
        var result = CaptureResult(pid: pid, name: "", startedAt: Date(), seconds: 0, conversations: [],
                                   packetCount: 0, packetLimitReached: false, captureFile: nil)

        // 1. Which local sockets belong to the process?
        let summary = Shell.runRaw(tcpdump, ["-r", rawFile.path, "-nn", "-tt", "-k", "-q"], timeout: 120)
        let endpoints = localEndpoints(ofPID: pid, summary: String(decoding: summary.stdout, as: UTF8.self))
        guard !endpoints.isEmpty else { return result }
        let filter = filterExpression(endpoints.sorted().prefix(endpointLimit))

        // 2. Every packet on those sockets, with payload.
        let detail = Shell.runRaw(tcpdump, ["-r", rawFile.path, "-nn", "-tt", "-k", "-x", "-c", String(analysisLimit + 1), filter], timeout: 180)
        var packets = parsePackets(detail.stdout)
        if packets.count > analysisLimit {
            packets.removeLast(packets.count - analysisLimit)
            result.packetLimitReached = true
        }
        if endpoints.count > endpointLimit { result.packetLimitReached = true }

        // 3. Names for the addresses, from DNS answers anywhere in the recording.
        let dns = Shell.runRaw(tcpdump, ["-r", rawFile.path, "-nn", "-tt", "-x", "udp port 53"], timeout: 60)
        let names = dnsNames(in: parsePackets(dns.stdout))

        result.packetCount = packets.count
        result.conversations = conversations(from: packets, endpoints: endpoints, names: names)

        if let filteredFile, !packets.isEmpty {
            let saved = Shell.run(tcpdump, ["-r", rawFile.path, "-w", filteredFile.path, filter], timeout: 120)
            if saved.succeeded { result.captureFile = filteredFile }
        }
        return result
    }

    // MARK: - Socket discovery

    public struct Endpoint: Hashable, Comparable, Sendable {
        public var host: String
        public var port: Int
        public static func < (a: Endpoint, b: Endpoint) -> Bool { (a.host, a.port) < (b.host, b.port) }
    }

    /// Local address/port pairs of packets that `tcpdump -k -q` labels with the given process.
    static func localEndpoints(ofPID pid: Int32, summary: String) -> Set<Endpoint> {
        var result: Set<Endpoint> = []
        for line in summary.split(whereSeparator: \.isNewline) {
            guard let header = parseHeader(String(line)), header.pid == pid || header.effectivePID == pid else { continue }
            let (source, destination) = addresses(in: header.rest)
            switch header.direction {
            case .outgoing: if let source { result.insert(source) }
            case .incoming: if let destination { result.insert(destination) }
            case .unknown: break
            }
        }
        return result
    }

    static func filterExpression<S: Sequence>(_ endpoints: S) -> String where S.Element == Endpoint {
        endpoints.map { "(host \($0.host) and port \($0.port))" }.joined(separator: " or ")
    }

    struct Header {
        var time: Double
        var interface = ""
        var pid: Int32?
        var effectivePID: Int32?
        var direction = CapturedPacket.Direction.unknown
        var rest: String        // the part after "IP " / "IP6 "
    }

    /// "1796109494.155365 (utun4, proc Python:35250, svc BE, out, so) IP 10.5.0.2.57038 > 104.20.23.154.80: tcp 123"
    static func parseHeader(_ line: String) -> Header? {
        guard let space = line.firstIndex(of: " "), let time = Double(line[..<space]) else { return nil }
        var rest = line[line.index(after: space)...]
        var header = Header(time: time, rest: "")

        if rest.hasPrefix("(") {
            // Process names may contain parentheses, so look for the end of the metadata by what follows it.
            guard let end = rest.range(of: ") IP6 ") ?? rest.range(of: ") IP ") else { return nil }
            let fields = rest[rest.index(after: rest.startIndex)..<end.lowerBound].components(separatedBy: ", ")
            header.interface = fields.first ?? ""
            for field in fields.dropFirst() {
                if field == "in" { header.direction = .incoming }
                else if field == "out" { header.direction = .outgoing }
                else if field.hasPrefix("proc "), let colon = field.lastIndex(of: ":") { header.pid = Int32(field[field.index(after: colon)...]) }
                else if field.hasPrefix("eproc "), let colon = field.lastIndex(of: ":") { header.effectivePID = Int32(field[field.index(after: colon)...]) }
            }
            rest = rest[rest.index(end.lowerBound, offsetBy: 2)...]
        }
        if rest.hasPrefix("IP6 ") { header.rest = String(rest.dropFirst(4)) }
        else if rest.hasPrefix("IP ") { header.rest = String(rest.dropFirst(3)) }
        else { return nil }
        return header
    }

    /// "10.5.0.2.57038 > 104.20.23.154.80: tcp 0" -> the two endpoints (nil where there is no port).
    static func addresses(in text: String) -> (source: Endpoint?, destination: Endpoint?) {
        guard let arrow = text.range(of: " > ") else { return (nil, nil) }
        let source = String(text[..<arrow.lowerBound])
        var destination = String(text[arrow.upperBound...])
        if let end = destination.range(of: ": ") { destination = String(destination[..<end.lowerBound]) }
        if destination.hasSuffix(":") { destination.removeLast() }
        return (endpoint(source), endpoint(destination))
    }

    /// tcpdump appends the port with a dot: "10.5.0.2.57038", "fe80::1.5353".
    static func endpoint(_ text: String) -> Endpoint? {
        guard let dot = text.lastIndex(of: "."), let port = Int(text[text.index(after: dot)...]) else { return nil }
        let host = String(text[..<dot])
        if !host.contains(":") && host.split(separator: ".").count != 4 { return nil }   // IPv4 without a port
        return Endpoint(host: host, port: port)
    }

    // MARK: - Packet decoding

    /// Parses `tcpdump -nn -tt [-k] -x` output: a header line per packet followed by hex lines.
    public static func parsePackets(_ output: Data) -> [CapturedPacket] {
        var packets: [CapturedPacket] = []
        var header: Header?
        var bytes: [UInt8] = []

        func finish() {
            if let header, let packet = decode(bytes, header: header) { packets.append(packet) }
            header = nil
            bytes.removeAll(keepingCapacity: true)
        }

        output.withUnsafeBytes { (buffer: UnsafeRawBufferPointer) in
            var i = 0
            let n = buffer.count
            while i < n {
                var end = i
                while end < n && buffer[end] != 0x0A { end += 1 }
                if buffer[i] == 0x09 {
                    // "\t0x0010:  6814 179a dece 0050 ..."
                    var j = i
                    while j < end && buffer[j] != 0x3A { j += 1 }
                    j += 1
                    var high: UInt8?
                    while j < end {
                        if let v = hexValue(buffer[j]) {
                            if let h = high { bytes.append(h << 4 | v); high = nil } else { high = v }
                        }
                        j += 1
                    }
                } else if end > i {
                    finish()
                    header = parseHeader(String(decoding: UnsafeRawBufferPointer(rebasing: buffer[i..<end]), as: UTF8.self))
                }
                i = end + 1
            }
        }
        finish()
        return packets
    }

    private static func hexValue(_ c: UInt8) -> UInt8? {
        switch c {
        case 0x30...0x39: c - 0x30
        case 0x61...0x66: c - 0x61 + 10
        case 0x41...0x46: c - 0x41 + 10
        default: nil
        }
    }

    /// Decodes an IPv4/IPv6 packet carrying TCP or UDP.
    static func decode(_ b: [UInt8], header: Header) -> CapturedPacket? {
        guard let first = b.first else { return nil }
        var proto: UInt8
        var offset: Int
        var end = b.count
        let source: String, destination: String

        switch first >> 4 {
        case 4:
            guard b.count >= 20 else { return nil }
            offset = Int(first & 0x0F) * 4
            let total = Int(b[2]) << 8 | Int(b[3])
            if total >= offset && total < end { end = total }      // drop link-layer padding
            proto = b[9]
            source = b[12..<16].map(String.init).joined(separator: ".")
            destination = b[16..<20].map(String.init).joined(separator: ".")
            // Later fragments have no transport header.
            if (Int(b[6] & 0x1F) << 8 | Int(b[7])) != 0 { proto = 0 }
        case 6:
            guard b.count >= 40 else { return nil }
            proto = b[6]
            offset = 40
            source = ipv6(b[8..<24])
            destination = ipv6(b[24..<40])
            // Skip extension headers (hop-by-hop, routing, fragment, destination options).
            while [0, 43, 44, 60].contains(proto), offset + 8 <= end {
                let next = b[offset]
                offset += proto == 44 ? 8 : (Int(b[offset + 1]) + 1) * 8
                proto = next
            }
        default:
            return nil
        }
        guard offset <= end else { return nil }

        var packet = CapturedPacket(
            time: header.time, interface: header.interface, pid: header.pid, effectivePID: header.effectivePID,
            direction: header.direction, proto: "other", sourceHost: source, sourcePort: nil,
            destinationHost: destination, destinationPort: nil, tcpSequence: nil, payload: Data())

        if proto == 6, offset + 20 <= end {
            let dataOffset = Int(b[offset + 12] >> 4) * 4
            packet.proto = "TCP"
            packet.sourcePort = Int(b[offset]) << 8 | Int(b[offset + 1])
            packet.destinationPort = Int(b[offset + 2]) << 8 | Int(b[offset + 3])
            packet.tcpSequence = UInt32(b[offset + 4]) << 24 | UInt32(b[offset + 5]) << 16 | UInt32(b[offset + 6]) << 8 | UInt32(b[offset + 7])
            if dataOffset >= 20, offset + dataOffset <= end { packet.payload = Data(b[(offset + dataOffset)..<end]) }
        } else if proto == 17, offset + 8 <= end {
            packet.proto = "UDP"
            packet.sourcePort = Int(b[offset]) << 8 | Int(b[offset + 1])
            packet.destinationPort = Int(b[offset + 2]) << 8 | Int(b[offset + 3])
            packet.payload = Data(b[(offset + 8)..<end])
        }
        return packet
    }

    private static func ipv6(_ bytes: ArraySlice<UInt8>) -> String {
        var address = in6_addr()
        withUnsafeMutableBytes(of: &address) { $0.copyBytes(from: bytes) }
        var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        inet_ntop(AF_INET6, &address, &text, socklen_t(text.count))
        return String(cString: text)
    }

    // MARK: - Conversations

    static func conversations(from packets: [CapturedPacket], endpoints: Set<Endpoint>, names: [String: String]) -> [CaptureConversation] {
        var order: [String] = []
        var byID: [String: CaptureConversation] = [:]
        var seen: [String: Set<UInt32>] = [:]          // TCP sequence numbers already counted, per direction
        var segmentBytes: [String: Int] = [:]

        for p in packets {
            guard let sport = p.sourcePort, let dport = p.destinationPort else { continue }
            // The unlabelled packets carry a direction too; fall back to which side is a known local socket.
            let outgoing: Bool
            switch p.direction {
            case .outgoing: outgoing = true
            case .incoming: outgoing = false
            case .unknown: outgoing = endpoints.contains(Endpoint(host: p.sourceHost, port: sport))
            }
            let local = outgoing ? format(p.sourceHost, sport) : format(p.destinationHost, dport)
            let remoteHost = outgoing ? p.destinationHost : p.sourceHost
            let remotePort = outgoing ? dport : sport
            let id = "\(p.proto) \(local) \(format(remoteHost, remotePort))"

            var c = byID[id] ?? {
                order.append(id)
                return CaptureConversation(
                    proto: p.proto, localAddress: local, remoteAddress: format(remoteHost, remotePort),
                    remoteHost: remoteHost, remotePort: remotePort, remoteName: names[remoteHost], kind: .empty,
                    bytesOut: 0, bytesIn: 0, packetsOut: 0, packetsIn: 0, firstSeen: p.time, lastSeen: p.time,
                    httpRequests: [], dnsQueries: [], segments: [], segmentsTruncated: false)
            }()
            c.lastSeen = p.time
            if outgoing { c.packetsOut += 1 } else { c.packetsIn += 1 }

            if !p.payload.isEmpty {
                // Count a retransmitted TCP segment once.
                if let sequence = p.tcpSequence {
                    let key = id + (outgoing ? ">" : "<")
                    guard seen[key, default: []].insert(sequence).inserted else { byID[id] = c; continue }
                }
                if outgoing { c.bytesOut += p.payload.count } else { c.bytesIn += p.payload.count }

                let used = segmentBytes[id, default: 0]
                if c.segments.count < segmentLimit && used < segmentByteLimit {
                    let piece = p.payload.prefix(segmentByteLimit - used)
                    c.segments.append(CaptureSegment(id: c.segments.count, time: p.time, outgoing: outgoing, data: Data(piece)))
                    segmentBytes[id] = used + piece.count
                    if piece.count < p.payload.count { c.segmentsTruncated = true }
                } else {
                    c.segmentsTruncated = true
                }
            }
            byID[id] = c
        }

        return order.compactMap { byID[$0] }.map(classify)
            .sorted { ($0.bytesOut + $0.bytesIn, $0.id) > ($1.bytesOut + $1.bytesIn, $1.id) }
    }

    /// Works out what the conversation carries from its first payloads.
    static func classify(_ conversation: CaptureConversation) -> CaptureConversation {
        var c = conversation
        guard !c.segments.isEmpty else { c.kind = .empty; return c }
        let firstOut = c.segments.first { $0.outgoing }?.data
        let isDNSPort = c.remotePort == 53 || c.remotePort == 5353

        if c.proto == "UDP" && isDNSPort {
            c.kind = .dns
            var queries: [String] = []
            for s in c.segments where s.outgoing {
                if let name = dnsMessage(s.data)?.question, !queries.contains(name) { queries.append(name) }
            }
            c.dnsQueries = queries
        } else if let hello = firstOut, let name = tlsServerName(hello) {
            c.kind = .tls
            c.remoteName = name
        } else if c.segments.prefix(4).contains(where: { isTLSRecord($0.data) }) {
            c.kind = .tls
        } else if c.segments.prefix(2).contains(where: { $0.data.starts(with: Array("SSH-".utf8)) }) {
            c.kind = .ssh
        } else if c.proto == "UDP" && c.remotePort == 443 {
            c.kind = .quic
        } else {
            let requests = c.segments.filter(\.outgoing).compactMap { httpRequest($0.data) }
            let isHTTPReply = c.segments.contains { !$0.outgoing && $0.data.starts(with: Array("HTTP/1.".utf8)) }
            if !requests.isEmpty || isHTTPReply {
                c.kind = .http
                c.httpRequests = requests.map(\.line)
                if let host = requests.compactMap(\.host).first { c.remoteName = host }
            } else {
                var sample = Data()
                for s in c.segments where sample.count < 4096 { sample.append(s.data.prefix(4096 - sample.count)) }
                c.kind = printableRatio(sample) >= 0.9 ? .plaintext : .binary
            }
        }
        return c
    }

    static func format(_ host: String, _ port: Int) -> String {
        host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    // MARK: - Protocol helpers

    public static func printable(_ data: Data) -> String {
        var scalars = String.UnicodeScalarView()
        for byte in data {
            switch byte {
            case 0x20...0x7E, 0x0A, 0x09: scalars.append(Unicode.Scalar(byte))
            case 0x0D: continue
            default: scalars.append("·")
            }
        }
        return String(scalars)
    }

    static func printableRatio(_ data: Data) -> Double {
        guard !data.isEmpty else { return 0 }
        let printable = data.reduce(0) { $0 + ((0x20...0x7E).contains($1) || $1 == 0x0A || $1 == 0x0D || $1 == 0x09 ? 1 : 0) }
        return Double(printable) / Double(data.count)
    }

    static func isTLSRecord(_ data: Data) -> Bool {
        let b = [UInt8](data.prefix(3))
        return b.count == 3 && (0x14...0x17).contains(b[0]) && b[1] == 3 && b[2] <= 4
    }

    /// Server name (SNI) from a TLS ClientHello, which is sent before encryption starts.
    static func tlsServerName(_ data: Data) -> String? {
        var r = Reader([UInt8](data))
        guard r.u8() == 0x16, r.u8() == 3, r.skip(3),      // record: handshake, version, length
              r.u8() == 1, r.skip(3),                       // handshake: ClientHello, length
              r.skip(2 + 32),                               // client version, random
              let session = r.u8(), r.skip(Int(session)),
              let suites = r.u16(), r.skip(Int(suites)),
              let compression = r.u8(), r.skip(Int(compression)),
              r.u16() != nil                                // extensions length
        else { return nil }
        while let type = r.u16(), let length = r.u16() {
            if type == 0 {
                guard r.skip(2), r.u8() == 0, let nameLength = r.u16(), let name = r.bytes(Int(nameLength)) else { return nil }
                return String(decoding: name, as: UTF8.self)
            }
            guard r.skip(Int(length)) else { return nil }
        }
        return nil
    }

    static func httpRequest(_ data: Data) -> (line: String, host: String?)? {
        let methods = ["GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "]
        let head = String(decoding: data.prefix(4096), as: UTF8.self)
        guard methods.contains(where: head.hasPrefix) else { return nil }
        let lines = head.components(separatedBy: "\r\n")
        guard let line = lines.first, line.contains(" HTTP/") else { return nil }
        let host = lines.dropFirst().first { $0.lowercased().hasPrefix("host:") }
            .map { $0.dropFirst(5).trimmingCharacters(in: .whitespaces) }
        return (line, host)
    }

    /// Address -> looked-up name, from DNS answers.
    static func dnsNames(in packets: [CapturedPacket]) -> [String: String] {
        var names: [String: String] = [:]
        for p in packets where p.sourcePort == 53 {
            guard let message = dnsMessage(p.payload), let name = message.question else { continue }
            for address in message.addresses { names[address] = name }
        }
        return names
    }

    /// The first question and the A/AAAA answers of a DNS message.
    static func dnsMessage(_ data: Data) -> (question: String?, addresses: [String])? {
        let b = [UInt8](data)
        guard b.count >= 12 else { return nil }
        let questions = Int(b[4]) << 8 | Int(b[5]), answers = Int(b[6]) << 8 | Int(b[7])
        guard questions >= 1, questions <= 8, answers <= 64 else { return nil }
        var offset = 12
        var question: String?
        for i in 0..<questions {
            guard let name = dnsName(b, &offset), offset + 4 <= b.count else { return nil }
            if i == 0 { question = name }
            offset += 4
        }
        var addresses: [String] = []
        for _ in 0..<answers {
            guard dnsName(b, &offset) != nil, offset + 10 <= b.count else { break }
            let type = Int(b[offset]) << 8 | Int(b[offset + 1])
            let length = Int(b[offset + 8]) << 8 | Int(b[offset + 9])
            offset += 10
            guard offset + length <= b.count else { break }
            if type == 1 && length == 4 { addresses.append(b[offset..<(offset + 4)].map(String.init).joined(separator: ".")) }
            if type == 28 && length == 16 { addresses.append(ipv6(b[offset..<(offset + 16)])) }
            offset += length
        }
        return (question, addresses)
    }

    /// Reads a possibly compressed DNS name at `offset`, leaving `offset` just after it.
    private static func dnsName(_ b: [UInt8], _ offset: inout Int) -> String? {
        var labels: [String] = []
        var position = offset
        var jumped = false
        var hops = 0
        while position < b.count {
            let length = Int(b[position])
            if length == 0 {
                if !jumped { offset = position + 1 }
                return labels.joined(separator: ".")
            }
            if length & 0xC0 == 0xC0 {
                guard position + 1 < b.count, hops < 16 else { return nil }
                if !jumped { offset = position + 2 }
                position = (length & 0x3F) << 8 | Int(b[position + 1])
                jumped = true
                hops += 1
                continue
            }
            guard length < 64, position + 1 + length <= b.count else { return nil }
            labels.append(String(decoding: b[(position + 1)..<(position + 1 + length)], as: UTF8.self))
            position += 1 + length
        }
        return nil
    }

    /// Bounds-checked big-endian reader.
    private struct Reader {
        let b: [UInt8]
        var i = 0
        init(_ bytes: [UInt8]) { b = bytes }
        mutating func u8() -> UInt8? {
            guard i < b.count else { return nil }
            defer { i += 1 }
            return b[i]
        }
        mutating func u16() -> UInt16? {
            guard i + 2 <= b.count else { return nil }
            defer { i += 2 }
            return UInt16(b[i]) << 8 | UInt16(b[i + 1])
        }
        mutating func skip(_ n: Int) -> Bool {
            guard n >= 0, i + n <= b.count else { return false }
            i += n
            return true
        }
        mutating func bytes(_ n: Int) -> [UInt8]? {
            guard n >= 0, i + n <= b.count else { return nil }
            defer { i += n }
            return Array(b[i..<(i + n)])
        }
    }
}
