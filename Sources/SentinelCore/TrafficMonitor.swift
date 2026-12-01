import Foundation

/// Measures how much data each process sends and receives, using `nettop`.
///
/// `nettop` reports the kernel's byte counters per open flow for every process, without needing
/// administrator rights. Each `sample()` compares those counters with the previous sample to
/// derive transfer rates, and keeps a short history so sustained uploads can be recognised.
public final class TrafficMonitor: @unchecked Sendable {
    /// One flow as reported by nettop at a point in time.
    public struct FlowReading: Sendable, Hashable {
        public var key: String              // nettop's own description, unique per flow
        public var proto: String
        public var localAddress: String
        public var remoteAddress: String?
        public var interface: String?
        public var bytesIn: UInt64
        public var bytesOut: UInt64
    }

    public struct ProcessReading: Sendable, Hashable {
        public var pid: Int32
        public var name: String
        public var flows: [FlowReading]
    }

    /// Length of the history used for `ProcessTraffic.sustainedUploadRate`.
    public static let window: TimeInterval = 60

    private struct Tracked {
        var name: String
        var firstSeen: Date
        var flows: [String: FlowReading] = [:]
        var bytesIn: UInt64 = 0
        var bytesOut: UInt64 = 0
        /// Bytes sent to non-loopback peers per sample, newest last.
        var uploads: [(date: Date, bytes: UInt64)] = []
    }

    private var tracked: [Int32: Tracked] = [:]
    private var lastSample: Date?
    private var latest: [Int32: ProcessTraffic] = [:]
    private let lock = NSLock()

    public init() {}

    /// The result of the most recent sample.
    public var current: [Int32: ProcessTraffic] {
        lock.lock(); defer { lock.unlock() }
        return latest
    }

    /// Process name as nettop reports it (possibly truncated), for processes libproc will not describe.
    public func name(of pid: Int32) -> String? {
        lock.lock(); defer { lock.unlock() }
        return tracked[pid]?.name
    }

    /// Takes a new reading and returns traffic per process ID.
    @discardableResult
    public func sample() -> [Int32: ProcessTraffic] {
        let out = Shell.run("/usr/bin/nettop", ["-L", "1", "-x", "-n", "-J", "bytes_in,bytes_out,interface"], timeout: 10)
        guard out.succeeded else { return current }
        return ingest(Self.parse(out.stdout), at: Date())
    }

    /// Folds a set of readings into the running state. Separate from `sample()` so it can be tested.
    @discardableResult
    public func ingest(_ readings: [ProcessReading], at now: Date) -> [Int32: ProcessTraffic] {
        lock.lock(); defer { lock.unlock() }
        let isBaseline = lastSample == nil
        let elapsed = lastSample.map { now.timeIntervalSince($0) } ?? 0
        var result: [Int32: ProcessTraffic] = [:]
        var next: [Int32: Tracked] = [:]

        for reading in readings {
            // A different name under the same PID means the PID was reused by a new process.
            let previous = tracked[reading.pid].flatMap { $0.name == reading.name ? $0 : nil }
            var state = previous ?? Tracked(name: reading.name, firstSeen: now)
            var deltaIn: UInt64 = 0, deltaOut: UInt64 = 0, deltaExternalOut: UInt64 = 0
            var flows: [TrafficFlow] = []
            var newFlows: [String: FlowReading] = [:]

            for flow in reading.flows {
                // Counters restart when a flow description is reused, so a drop counts from zero.
                let old = state.flows[flow.key]
                let dIn = old.map { flow.bytesIn >= $0.bytesIn ? flow.bytesIn - $0.bytesIn : flow.bytesIn } ?? flow.bytesIn
                let dOut = old.map { flow.bytesOut >= $0.bytesOut ? flow.bytesOut - $0.bytesOut : flow.bytesOut } ?? flow.bytesOut
                deltaIn += dIn
                deltaOut += dOut
                if !flow.isLoopback { deltaExternalOut += dOut }
                newFlows[flow.key] = flow
                // Before the second sample there is no interval to divide by.
                let measurable = !isBaseline && elapsed > 0
                flows.append(TrafficFlow(
                    key: flow.key, proto: flow.proto, localAddress: flow.localAddress,
                    remoteAddress: flow.remoteAddress, interface: flow.interface,
                    bytesIn: flow.bytesIn, bytesOut: flow.bytesOut,
                    rateIn: measurable ? Double(dIn) / elapsed : 0,
                    rateOut: measurable ? Double(dOut) / elapsed : 0))
            }

            state.flows = newFlows
            state.bytesIn += deltaIn
            state.bytesOut += deltaOut
            // What was already transferred before monitoring began is a total, not a rate.
            let measurable = !isBaseline && elapsed > 0
            if measurable {
                state.uploads.append((now, deltaExternalOut))
            }
            state.uploads.removeAll { now.timeIntervalSince($0.date) >= Self.window }

            let observed = min(Self.window, now.timeIntervalSince(state.firstSeen))
            let uploaded = state.uploads.reduce(UInt64(0)) { $0 + $1.bytes }
            result[reading.pid] = ProcessTraffic(
                bytesIn: state.bytesIn, bytesOut: state.bytesOut,
                rateIn: measurable ? Double(deltaIn) / elapsed : 0,
                rateOut: measurable ? Double(deltaOut) / elapsed : 0,
                sustainedUploadRate: observed > 0 ? Double(uploaded) / observed : 0,
                windowSeconds: observed,
                flows: flows.filter { $0.bytesIn > 0 || $0.bytesOut > 0 }
                    .sorted { ($0.bytesOut + $0.bytesIn, $0.key) > ($1.bytesOut + $1.bytesIn, $1.key) })
            next[reading.pid] = state
        }

        tracked = next
        lastSample = now
        latest = result
        return result
    }

    // MARK: - Parsing

    /// Parses `nettop -L 1 -x -n -J bytes_in,bytes_out,interface` output.
    ///
    /// The first line names the columns. A row whose first field starts with a protocol
    /// ("tcp4 …") is a flow belonging to the process row above it ("name.pid").
    public static func parse(_ output: String) -> [ProcessReading] {
        var lines = output.split(whereSeparator: \.isNewline).map(String.init)[...]
        guard let header = lines.popFirst() else { return [] }
        let columns = header.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
        guard let inIndex = columns.firstIndex(of: "bytes_in"), let outIndex = columns.firstIndex(of: "bytes_out") else { return [] }
        let interfaceIndex = columns.firstIndex(of: "interface")

        var result: [ProcessReading] = []
        for line in lines {
            let fields = line.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
            guard let first = fields.first, !first.isEmpty else { continue }
            func number(_ index: Int) -> UInt64 { index < fields.count ? UInt64(fields[index]) ?? 0 : 0 }

            if let flow = parseFlow(first) {
                guard !result.isEmpty else { continue }
                var reading = flow
                reading.bytesIn = number(inIndex)
                reading.bytesOut = number(outIndex)
                if let i = interfaceIndex, i < fields.count, !fields[i].isEmpty { reading.interface = fields[i] }
                result[result.count - 1].flows.append(reading)
            } else if let dot = first.lastIndex(of: "."), let pid = Int32(first[first.index(after: dot)...]) {
                result.append(ProcessReading(pid: pid, name: String(first[..<dot]), flows: []))
            }
        }
        return result
    }

    /// "tcp4 10.0.0.2:59134<->17.1.2.3:5223" or "udp6 fe80::1%en0.5353<->*.*".
    static func parseFlow(_ description: String) -> FlowReading? {
        let parts = description.split(separator: " ", maxSplits: 1).map(String.init)
        guard parts.count == 2, ["tcp4", "tcp6", "udp4", "udp6"].contains(parts[0]) else { return nil }
        let isV6 = parts[0].hasSuffix("6")
        let ends = parts[1].components(separatedBy: "<->")
        guard ends.count == 2 else { return nil }

        // nettop writes IPv6 endpoints as "address.port"; normalise to the "[address]:port" used elsewhere.
        func endpoint(_ s: String) -> String? {
            guard isV6 else { return s == "*:*" ? nil : s }
            guard s != "*.*", let dot = s.lastIndex(of: ".") else { return nil }
            let host = s[..<dot], port = s[s.index(after: dot)...]
            return host == "*" ? "*:\(port)" : "[\(host)]:\(port)"
        }
        return FlowReading(
            key: description, proto: parts[0].hasPrefix("tcp") ? "TCP" : "UDP",
            localAddress: endpoint(ends[0]) ?? "*:*", remoteAddress: endpoint(ends[1]),
            interface: nil, bytesIn: 0, bytesOut: 0)
    }
}

extension TrafficMonitor.FlowReading {
    /// Traffic that never leaves this Mac.
    var isLoopback: Bool {
        if interface == "lo0" { return true }
        return remoteAddress.map { AddressClassifier.isLoopback(AddressClassifier.host(of: $0)) } ?? false
    }
}
