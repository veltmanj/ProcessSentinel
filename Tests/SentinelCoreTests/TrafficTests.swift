import Foundation
import Testing
@testable import SentinelCore

// MARK: - Traffic meter

@Suite("Traffic meter")
struct TrafficMeterTests {
    static let nettop = """
    ,bytes_in,bytes_out,interface,
    launchd.1,0,0,,
    tcp4 127.0.0.1:8021<->*:*,,,lo0,
    apsd.423,11256,36869,,
    tcp4 10.5.0.2:59134<->17.188.185.133:5223,11256,36869,utun4,
    Code Helper (Plu.27031,300,900,,
    tcp6 fe80::1087:d5f7:a76e:bfcc.56172<->fe80::c59:1324:e8f4:5485.64017,300,900,en1,
    udp4 *:*<->*:*,,,,
    """

    @Test func parsesNettopOutput() {
        let readings = TrafficMonitor.parse(Self.nettop)
        #expect(readings.map(\.pid) == [1, 423, 27031])
        #expect(readings[2].name == "Code Helper (Plu")

        let apsd = readings[1].flows[0]
        #expect(apsd.proto == "TCP")
        #expect(apsd.localAddress == "10.5.0.2:59134")
        #expect(apsd.remoteAddress == "17.188.185.133:5223")
        #expect(apsd.interface == "utun4")
        #expect(apsd.bytesIn == 11256 && apsd.bytesOut == 36869)

        let v6 = readings[2].flows[0]
        #expect(v6.remoteAddress == "[fe80::c59:1324:e8f4:5485]:64017")
        #expect(readings[2].flows[1].remoteAddress == nil)
        #expect(readings[0].flows[0].isLoopback)
        #expect(TrafficMonitor.parseFlow("udp6 *.3722<->*.*")?.localAddress == "*:3722")
    }

    private func reading(_ pid: Int32, _ flows: [(String, UInt64, UInt64)], name: String = "app") -> TrafficMonitor.ProcessReading {
        .init(pid: pid, name: name, flows: flows.map {
            var f = TrafficMonitor.parseFlow($0.0)!
            f.bytesIn = $0.1
            f.bytesOut = $0.2
            return f
        })
    }

    @Test func derivesRatesFromConsecutiveSamples() {
        let monitor = TrafficMonitor()
        let t0 = Date(timeIntervalSince1970: 1000)
        let flow = "tcp4 10.0.0.2:5000<->93.184.216.34:443"

        // What a flow carried before monitoring began is a total, not a rate.
        let first = monitor.ingest([reading(7, [(flow, 1000, 4000)])], at: t0)[7]!
        #expect(first.rateOut == 0 && first.bytesOut == 4000)

        let second = monitor.ingest([reading(7, [(flow, 1600, 10_000)])], at: t0 + 2)[7]!
        #expect(second.rateOut == 3000)
        #expect(second.rateIn == 300)
        #expect(second.bytesOut == 10_000)
        #expect(second.flows.first?.rateOut == 3000)

        // The flow closes and a new one opens: its bytes are all new, and the total keeps growing.
        let other = "tcp4 10.0.0.2:5001<->93.184.216.34:443"
        let third = monitor.ingest([reading(7, [(other, 0, 500)])], at: t0 + 4)[7]!
        #expect(third.rateOut == 250)
        #expect(third.bytesOut == 10_500)
    }

    @Test func reusedPIDStartsOver() {
        let monitor = TrafficMonitor()
        let t0 = Date(timeIntervalSince1970: 1000)
        let flow = "tcp4 10.0.0.2:5000<->93.184.216.34:443"
        monitor.ingest([reading(7, [(flow, 0, 9000)], name: "old")], at: t0)
        let fresh = monitor.ingest([reading(7, [(flow, 0, 100)], name: "new")], at: t0 + 3)[7]!
        #expect(fresh.bytesOut == 100)
    }

    @Test func sustainedUploadIgnoresLoopbackAndNeedsAWindow() {
        let monitor = TrafficMonitor()
        let t0 = Date(timeIntervalSince1970: 1000)
        let external = "tcp4 10.0.0.2:5000<->93.184.216.34:443"
        let local = "tcp4 127.0.0.1:5001<->127.0.0.1:9000"
        var last: ProcessTraffic?
        // 100 KB/s to the internet and 1 MB/s over loopback, for 40 seconds.
        for i in 0...20 {
            let sent = UInt64(i) * 200_000
            last = monitor.ingest([reading(7, [(external, 0, sent), (local, 0, sent * 10)])], at: t0 + Double(i * 2))[7]
        }
        #expect(last!.windowSeconds == 40)
        #expect(abs(last!.sustainedUploadRate - 100_000) < 1)

        var record = ProcessRecord(pid: 7, name: "tool", path: "/Users/x/tool", signing: SigningInfo(status: .unsigned), traffic: last)
        #expect(RiskEngine().assess(record).findings.contains { $0.code == "net.upload" && $0.weight == 20 })

        // A short burst is not sustained.
        record.traffic?.windowSeconds = 10
        #expect(!RiskEngine().assess(record).findings.contains { $0.code == "net.upload" })

        // Apple and known vendors are not scored on network behaviour.
        record.traffic = last
        record.signing = SigningInfo(status: .applePlatform, identifier: "com.apple.x")
        #expect(RiskEngine().assess(record).score == 0)
    }

    @Test func formatsSizes() {
        #expect(ByteFormat.size(840) == "840 B")
        #expect(ByteFormat.size(12_400) == "12 KB")
        #expect(ByteFormat.size(3_400_000) == "3.4 MB")
        #expect(ByteFormat.rate(50_000) == "50 KB/s")
    }
}

// MARK: - Packet capture

/// Builds packets and renders them the way `tcpdump -nn -tt -k -x` prints them.
private enum Wire {
    static func tcp(_ src: [UInt8], _ sport: Int, _ dst: [UInt8], _ dport: Int, seq: UInt32, _ payload: [UInt8]) -> [UInt8] {
        let total = 40 + payload.count
        var b: [UInt8] = [0x45, 0, UInt8(total >> 8), UInt8(total & 0xFF), 0, 0, 0x40, 0, 64, 6, 0, 0] + src + dst
        b += [UInt8(sport >> 8), UInt8(sport & 0xFF), UInt8(dport >> 8), UInt8(dport & 0xFF)]
        b += [UInt8(seq >> 24), UInt8(seq >> 16 & 0xFF), UInt8(seq >> 8 & 0xFF), UInt8(seq & 0xFF)]
        b += [0, 0, 0, 0, 0x50, 0x18, 0xFF, 0xFF, 0, 0, 0, 0]
        return b + payload
    }

    static func udp(_ src: [UInt8], _ sport: Int, _ dst: [UInt8], _ dport: Int, _ payload: [UInt8]) -> [UInt8] {
        let total = 28 + payload.count
        var b: [UInt8] = [0x45, 0, UInt8(total >> 8), UInt8(total & 0xFF), 0, 0, 0, 0, 64, 17, 0, 0] + src + dst
        b += [UInt8(sport >> 8), UInt8(sport & 0xFF), UInt8(dport >> 8), UInt8(dport & 0xFF)]
        b += [UInt8((8 + payload.count) >> 8), UInt8((8 + payload.count) & 0xFF), 0, 0]
        return b + payload
    }

    static func dump(_ header: String, _ bytes: [UInt8]) -> String {
        var lines = [header]
        for start in stride(from: 0, to: bytes.count, by: 16) {
            let row = bytes[start..<min(start + 16, bytes.count)]
            var groups: [String] = []
            for i in stride(from: row.startIndex, to: row.endIndex, by: 2) {
                groups.append(row[i..<min(i + 2, row.endIndex)].map { String(format: "%02x", $0) }.joined())
            }
            lines.append("\t0x\(String(format: "%04x", start)):  \(groups.joined(separator: " "))")
        }
        return lines.joined(separator: "\n") + "\n"
    }

    static func clientHello(serverName: String) -> [UInt8] {
        let name = Array(serverName.utf8)
        func u16(_ n: Int) -> [UInt8] { [UInt8(n >> 8), UInt8(n & 0xFF)] }
        let sni = u16(0) + u16(name.count + 5) + u16(name.count + 3) + [0] + u16(name.count) + name
        let other: [UInt8] = u16(0x000A) + u16(2) + [0, 0x1D]       // an unrelated extension first
        let extensions = other + sni
        let body: [UInt8] = [3, 3] + [UInt8](repeating: 7, count: 32) + [0] + u16(2) + [0x13, 0x01] + [1, 0] + u16(extensions.count) + extensions
        let handshake: [UInt8] = [1, 0] + u16(body.count) + body
        return [0x16, 3, 1] + u16(handshake.count) + handshake
    }

    static func dnsAnswer(name: String, address: [UInt8]) -> [UInt8] {
        var b: [UInt8] = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]
        for label in name.split(separator: ".") { b += [UInt8(label.utf8.count)] + Array(label.utf8) }
        b += [0, 0, 1, 0, 1]
        b += [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4] + address      // compressed pointer to the question name
        return b
    }
}

@Suite("Packet capture")
struct PacketCaptureTests {
    static let local: [UInt8] = [10, 5, 0, 2]
    static let server: [UInt8] = [104, 20, 23, 154]

    @Test func parsesMetadataHeaders() {
        let h = PacketCapture.parseHeader("1796109494.155170 (utun4, proc kernel_task:0, eproc Code Helper (Plu:27031, svc BE, in, so) IP 104.20.23.154.80 > 10.5.0.2.57038: tcp 0")!
        #expect(h.interface == "utun4")
        #expect(h.pid == 0 && h.effectivePID == 27031)
        #expect(h.direction == .incoming)
        #expect(h.rest == "104.20.23.154.80 > 10.5.0.2.57038: tcp 0")

        // No process label at all, as macOS writes for many outgoing packets.
        let bare = PacketCapture.parseHeader("1796109494.137287 (utun4, svc BE, out, so) IP 10.5.0.2.57038 > 104.20.23.154.80: tcp 0")!
        #expect(bare.pid == nil && bare.direction == .outgoing)
        #expect(PacketCapture.parseHeader("1796109494.1 (en1, svc BE, in) ARP, Request who-has 10.0.0.1") == nil)
    }

    @Test func findsTheSocketsOfAProcess() {
        let summary = """
        1.0 (utun4, proc Python:35250, svc BE, out, so) IP 10.5.0.2.57038 > 104.20.23.154.80: tcp 0
        1.1 (utun4, proc kernel_task:0, eproc Python:35250, svc BE, in, so) IP 172.66.157.237.443 > 10.5.0.2.57039: tcp 1368
        1.2 (utun4, svc BE, out, so) IP 10.5.0.2.57040 > 104.20.23.154.80: tcp 123
        1.3 (en1, proc rapportd:688, svc BE, out, so) IP6 fe80::1087:d5f7:a76e:bfcc.56172 > fe80::c59:1324:e8f4:5485.64017: tcp 0
        1.4 (en1, proc Python:35250, svc BE, out) IP 10.5.0.2 > 10.5.0.1: ICMP echo request, id 1, seq 1, length 64
        """
        let mine = PacketCapture.localEndpoints(ofPID: 35250, summary: summary)
        #expect(mine == [.init(host: "10.5.0.2", port: 57038), .init(host: "10.5.0.2", port: 57039)])
        #expect(PacketCapture.localEndpoints(ofPID: 688, summary: summary) == [.init(host: "fe80::1087:d5f7:a76e:bfcc", port: 56172)])
        #expect(PacketCapture.filterExpression(mine.sorted()) == "(host 10.5.0.2 and port 57038) or (host 10.5.0.2 and port 57039)")
    }

    @Test func decodesPacketsFromHexDump() {
        let request = Array("GET /?probe=1 HTTP/1.1\r\nHost: example.com\r\n\r\n".utf8)
        let text = Wire.dump("1.5 (utun4, svc BE, out, so) IP 10.5.0.2.57038 > 104.20.23.154.80: Flags [P.], length \(request.count)",
                             Wire.tcp(Self.local, 57038, Self.server, 80, seq: 1000, request))
        let packets = PacketCapture.parsePackets(Data(text.utf8))
        #expect(packets.count == 1)
        let p = packets[0]
        #expect(p.proto == "TCP" && p.direction == .outgoing && p.pid == nil)
        #expect(p.sourceHost == "10.5.0.2" && p.sourcePort == 57038)
        #expect(p.destinationHost == "104.20.23.154" && p.destinationPort == 80)
        #expect(p.tcpSequence == 1000)
        #expect([UInt8](p.payload) == request)
    }

    @Test func readsPlainHTTPIncludingUnlabelledPackets() {
        let request = Array("GET /?probe=1 HTTP/1.1\r\nHost: example.com\r\n\r\n".utf8)
        let reply = Array("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".utf8)
        var text = ""
        // The request carries no process label; the reply is labelled through its effective process.
        text += Wire.dump("1.0 (utun4, svc BE, out, so) IP x", Wire.tcp(Self.local, 57038, Self.server, 80, seq: 1, request))
        text += Wire.dump("1.1 (utun4, svc BE, out, so) IP x", Wire.tcp(Self.local, 57038, Self.server, 80, seq: 1, request))   // retransmission
        text += Wire.dump("1.2 (utun4, proc kernel_task:0, eproc Python:35250, svc BE, in, so) IP x", Wire.tcp(Self.server, 80, Self.local, 57038, seq: 9, reply))

        let conversations = PacketCapture.conversations(
            from: PacketCapture.parsePackets(Data(text.utf8)),
            endpoints: [.init(host: "10.5.0.2", port: 57038)], names: [:])
        #expect(conversations.count == 1)
        let c = conversations[0]
        #expect(c.kind == .http && c.kind.isReadable)
        #expect(c.remoteName == "example.com" && c.title == "example.com:80")
        #expect(c.remoteAddress == "104.20.23.154:80")
        #expect(c.httpRequests == ["GET /?probe=1 HTTP/1.1"])
        #expect(c.bytesOut == request.count && c.bytesIn == reply.count)
        #expect(c.packetsOut == 2 && c.packetsIn == 1)
        #expect(c.segments.map(\.outgoing) == [true, false])
        #expect(c.segments[1].text.hasSuffix("ok"))
    }

    @Test func recognisesEncryptedTrafficAndItsServerName() {
        let hello = Wire.clientHello(serverName: "example.org")
        #expect(PacketCapture.tlsServerName(Data(hello)) == "example.org")
        #expect(PacketCapture.tlsServerName(Data(hello.prefix(40))) == nil)

        var text = Wire.dump("1.0 (utun4, proc Python:1, svc BE, out, so) IP x", Wire.tcp(Self.local, 57039, Self.server, 443, seq: 1, hello))
        text += Wire.dump("1.1 (utun4, proc Python:1, svc BE, in, so) IP x", Wire.tcp(Self.server, 443, Self.local, 57039, seq: 1, [0x17, 3, 3, 0, 2, 0xAB, 0xCD]))
        let c = PacketCapture.conversations(from: PacketCapture.parsePackets(Data(text.utf8)), endpoints: [], names: ["104.20.23.154": "ignored.example"])[0]
        #expect(c.kind == .tls && c.kind.isEncrypted && !c.kind.isReadable)
        #expect(c.remoteName == "example.org")
    }

    @Test func classifiesPlainTextAndBinaryPayloads() {
        func kind(_ payload: [UInt8]) -> TrafficKind {
            let text = Wire.dump("1.0 (en0, proc sh:1, svc BE, in, so) IP x", Wire.tcp(Self.server, 4444, Self.local, 50000, seq: 1, payload))
            return PacketCapture.conversations(from: PacketCapture.parsePackets(Data(text.utf8)), endpoints: [], names: [:])[0].kind
        }
        #expect(kind(Array("whoami; cat /etc/passwd\n".utf8)) == .plaintext)
        #expect(kind((0..<200).map { UInt8(truncatingIfNeeded: $0 &* 37 &+ 129) }) == .binary)
        #expect(kind(Array("SSH-2.0-OpenSSH_9.6\r\n".utf8)) == .ssh)
    }

    @Test func namesAddressesFromDNSAnswers() {
        let answer = Wire.dnsAnswer(name: "bolt.dropbox.com", address: [162, 125, 21, 3])
        let message = PacketCapture.dnsMessage(Data(answer))
        #expect(message?.question == "bolt.dropbox.com")
        #expect(message?.addresses == ["162.125.21.3"])

        let text = Wire.dump("1.0 IP 100.64.0.2.53 > 10.5.0.2.49311: 11421 1/0/0 A 162.125.21.3 (50)", Wire.udp([100, 64, 0, 2], 53, Self.local, 49311, answer))
        #expect(PacketCapture.dnsNames(in: PacketCapture.parsePackets(Data(text.utf8))) == ["162.125.21.3": "bolt.dropbox.com"])
    }

    @Test func recordCommandQuotesPathsAndStopsTheRecorder() {
        let command = PacketCapture.recordCommand(rawFile: "/tmp/it's/all.pcapng", logFile: "/tmp/log", stopFile: "/tmp/stop", seconds: 15, owner: 501)
        #expect(command.contains("-w '/tmp/it'\\''s/all.pcapng'"))
        #expect(command.contains("[ $i -lt 15 ]"))
        #expect(command.contains("kill -KILL $T"))
        #expect(command.contains("chown 501 "))
        #expect(command.hasSuffix("echo \"recorded $i\""))
    }
}
