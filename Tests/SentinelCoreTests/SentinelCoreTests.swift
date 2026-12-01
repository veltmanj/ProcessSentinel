import CryptoKit
import Foundation
import Testing
@testable import SentinelCore

private let engine = RiskEngine()

private func conn(_ local: String, _ remote: String? = nil, state: String? = "ESTABLISHED", proto: String = "TCP") -> NetworkConnection {
    NetworkConnection(pid: 100, fd: "3u", proto: proto, localAddress: local, remoteAddress: remote, state: state)
}

@Suite("Risk engine")
struct RiskEngineTests {
    @Test func appleBinaryWithNetworkIsLowRisk() {
        let p = ProcessRecord(pid: 100, name: "rapportd", path: "/usr/libexec/rapportd",
                              signing: SigningInfo(status: .applePlatform, identifier: "com.apple.rapportd"),
                              connections: [conn("*:49152", state: "LISTEN"), conn("192.168.1.2:5000", "17.1.2.3:443")])
        #expect(engine.assess(p).score == 0)
    }

    @Test func knownVendorIsAccountedFor() {
        let p = ProcessRecord(pid: 101, name: "Dropbox", path: "/Applications/Dropbox.app/Contents/MacOS/Dropbox",
                              signing: SigningInfo(status: .developerID, identifier: "com.getdropbox.dropbox", teamID: "G7HH3F8CAK"),
                              connections: [conn("*:17500", state: "LISTEN"), conn("10.0.0.2:5555", "162.125.1.1:443")])
        let a = engine.assess(p)
        #expect(a.score < 20)
        #expect(a.findings.contains { $0.code == "sig.vendor" })
    }

    @Test func unsignedHiddenListenerIsHighRisk() {
        let p = ProcessRecord(pid: 102, name: "updater", path: "/Users/x/.local/share/updater",
                              signing: SigningInfo(status: .unsigned),
                              connections: [conn("*:4444", state: "LISTEN")],
                              persistenceItems: ["/Users/x/Library/LaunchAgents/com.updater.plist"])
        let a = engine.assess(p)
        #expect(a.level == .high)
        #expect(Set(a.findings.map(\.code)).isSuperset(of: ["sig.unsigned", "loc.hidden", "net.listen", "net.badListen", "persist.launchd"]))
    }

    @Test func masqueradingProcessIsCritical() {
        let p = ProcessRecord(pid: 103, name: "WindowServer", path: "/Users/Shared/WindowServer",
                              signing: SigningInfo(status: .adHoc))
        let a = engine.assess(p)
        #expect(a.findings.contains { $0.code == "name.masquerade" && $0.severity == .critical })
        #expect(a.score >= 45)
    }

    @Test func reverseShellDetected() {
        let p = ProcessRecord(pid: 104, name: "bash", path: "/bin/bash",
                              signing: SigningInfo(status: .applePlatform, identifier: "com.apple.bash"),
                              connections: [conn("192.168.1.2:50000", "203.0.113.9:4444")])
        let a = engine.assess(p)
        #expect(a.findings.contains { $0.code == "net.shell" })
        #expect(a.score >= 45)
    }

    @Test func deletedBinaryFlagged() {
        let p = ProcessRecord(pid: 105, name: "x", path: "/tmp/x", signing: SigningInfo(status: .unknown), binaryExists: false)
        let a = engine.assess(p)
        #expect(a.findings.contains { $0.code == "file.deleted" })
        #expect(a.findings.contains { $0.code == "loc.temp" })
    }

    @Test func scoreIsClamped() {
        let p = ProcessRecord(pid: 106, uid: 0, name: "launchd", path: "/tmp/.x/.launchd",
                              injectionVariables: ["DYLD_INSERT_LIBRARIES=/tmp/a.dylib"],
                              signing: SigningInfo(status: .invalid), binaryExists: false,
                              connections: [conn("*:31337", state: "LISTEN")])
        #expect(engine.assess(p).score == 100)
    }
}

@Suite("Network parsing")
struct NetworkTests {
    @Test func parsesLsofFieldOutput() {
        let output = """
        p123
        cfoo
        f5
        PTCP
        n*:8080
        TST=LISTEN
        f6
        PTCP
        n192.168.1.4:50123->93.184.216.34:443
        TST=ESTABLISHED
        TQR=0
        p456
        cbar
        f9
        PUDP
        n[::1]:5353
        """
        let r = NetworkInspector.parse(output)
        #expect(r[123]?.count == 2)
        #expect(r[123]?[0].isListening == true)
        #expect(r[123]?[0].isExposed == true)
        #expect(r[123]?[1].hasExternalPeer == true)
        #expect(r[123]?[1].remotePort == 443)
        #expect(r[456]?[0].isListening == true)
        #expect(r[456]?[0].isExposed == false)
    }

    @Test func classifiesAddresses() {
        #expect(AddressClassifier.isExternal("8.8.8.8"))
        #expect(!AddressClassifier.isExternal("172.20.1.1"))
        #expect(AddressClassifier.isExternal("172.32.1.1"))
        #expect(!AddressClassifier.isExternal("fe80::1"))
        #expect(AddressClassifier.host(of: "[2001:db8::1]:443") == "2001:db8::1")
    }
}

@Suite("Ledger")
struct LedgerTests {
    private func makeProcess(sha: String, status: SigningStatus = .unsigned) -> MonitoredProcess {
        let r = ProcessRecord(pid: 1, name: "tool", path: "/tmp/tool", signing: SigningInfo(status: status), sha256: sha)
        return MonitoredProcess(record: r, assessment: RiskAssessment(score: 50, findings: []),
                                identity: ProcessIdentity.of(r), disposition: .normal)
    }

    @Test func persistsAndMatches() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("ledger-\(UUID()).json")
        defer { try? FileManager.default.removeItem(at: url) }

        let ledger = Ledger(fileURL: url)
        let p = makeProcess(sha: "abc")
        let entry = ledger.record(p, in: .greylist, action: "flagged")
        #expect(ledger.match(p)?.id == entry.id)

        ledger.move(entry.id, to: .blacklist, action: "malicious")
        let reloaded = Ledger(fileURL: url)
        #expect(reloaded.match(p)?.list == .blacklist)
        #expect(reloaded.entry(id: entry.id)?.history.count == 2)
    }

    @Test func blacklistMatchesByHashAcrossIdentities() {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("ledger-\(UUID()).json")
        defer { try? FileManager.default.removeItem(at: url) }
        let ledger = Ledger(fileURL: url)
        ledger.record(makeProcess(sha: "deadbeef"), in: .blacklist, action: "bad")

        // Same binary, now ad-hoc signed and renamed: different identity key, same hash.
        var r = ProcessRecord(pid: 2, name: "renamed", path: "/tmp/renamed",
                              signing: SigningInfo(status: .otherSigned, identifier: "x", teamID: "T"), sha256: "deadbeef")
        r.name = "renamed"
        let p = MonitoredProcess(record: r, assessment: RiskAssessment(score: 0, findings: []),
                                 identity: ProcessIdentity.of(r), disposition: .normal)
        #expect(ledger.match(p)?.list == .blacklist)
    }
}

@Suite("File hashing")
struct FileHashingTests {
    @Test func hashesFilesLargerThanTheReadBuffer() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("hash-\(UUID()).bin")
        defer { try? FileManager.default.removeItem(at: url) }

        try Data("abc".utf8).write(to: url)
        #expect(FileInspector().sha256(path: url.path) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

        // 700 KB spans several 256 KB reads and ends mid-buffer.
        let large = Data((0..<700_000).map { UInt8(truncatingIfNeeded: $0 &* 31) })
        try large.write(to: url)
        let expected = SHA256.hash(data: large).map { String(format: "%02x", $0) }.joined()
        #expect(FileInspector().sha256(path: url.path) == expected)
        #expect(FileInspector().sha256(path: url.path + ".missing") == nil)
    }
}

@Suite("Live system")
struct LiveTests {
    @Test func enumeratesProcesses() {
        let pids = ProcessEnumerator.allPIDs()
        #expect(pids.count > 10)
        #expect(ProcessEnumerator.basicInfo(getpid()) != nil)
        #expect(ProcessEnumerator.executablePath(getpid()) != nil)
    }

    @Test func appleBinarySignature() {
        let info = SigningInspector().inspect(path: "/bin/ls")
        #expect(info.status == .applePlatform)
    }
}
