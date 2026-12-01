import Foundation

public struct ShellResult: Sendable {
    public var status: Int32
    public var stdout: String
    public var stderr: String
    public var succeeded: Bool { status == 0 }
}

public enum Shell {
    /// Runs an executable directly (no shell interpolation) and captures its output.
    @discardableResult
    public static func run(_ executable: String, _ arguments: [String], timeout: TimeInterval = 30) -> ShellResult {
        let raw = runRaw(executable, arguments, timeout: timeout)
        return ShellResult(status: raw.status, stdout: String(decoding: raw.stdout, as: UTF8.self), stderr: raw.stderr)
    }

    /// Like `run`, but returns standard output as bytes — for large or non-text output.
    public static func runRaw(_ executable: String, _ arguments: [String], timeout: TimeInterval = 30)
        -> (status: Int32, stdout: Data, stderr: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        let out = Pipe(), err = Pipe()
        process.standardOutput = out
        process.standardError = err
        process.standardInput = FileHandle.nullDevice
        do {
            try process.run()
        } catch {
            return (-1, Data(), error.localizedDescription)
        }

        let timer = DispatchSource.makeTimerSource(queue: .global())
        timer.schedule(deadline: .now() + timeout)
        timer.setEventHandler { if process.isRunning { process.terminate() } }
        timer.resume()

        // Read both pipes concurrently so a full stderr buffer can't deadlock us.
        var errData = Data()
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global().async {
            errData = err.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        let outData = out.fileHandleForReading.readDataToEndOfFile()
        group.wait()
        process.waitUntilExit()
        timer.cancel()

        return (process.terminationStatus, outData, String(decoding: errData, as: UTF8.self))
    }

    /// Single-quotes a string for safe use inside a /bin/sh command line.
    public static func quote(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// Runs a shell command with administrator privileges via the standard macOS auth prompt.
    /// The command is passed to AppleScript as an argument, never interpolated into script source.
    @discardableResult
    public static func runAsAdmin(_ command: String) -> ShellResult {
        run("/usr/bin/osascript", [
            "-e", "on run argv",
            "-e", "return do shell script (item 1 of argv) with administrator privileges without altering line endings",
            "-e", "end run",
            command,
        ], timeout: 300)
    }
}

// MARK: - Address helpers

public enum AddressClassifier {
    /// "192.168.1.5:443" -> "192.168.1.5", "[::1]:631" -> "::1", "*:5000" -> "*"
    public static func host(of address: String) -> String {
        if address.hasPrefix("["), let close = address.firstIndex(of: "]") {
            return String(address[address.index(after: address.startIndex)..<close])
        }
        guard let colon = address.lastIndex(of: ":") else { return address }
        return String(address[..<colon])
    }

    public static func port(of address: String) -> Int? {
        guard let colon = address.lastIndex(of: ":") else { return nil }
        return Int(address[address.index(after: colon)...])
    }

    public static func isLoopback(_ host: String) -> Bool {
        host.hasPrefix("127.") || host == "::1" || host == "localhost" || host.hasPrefix("::ffff:127.")
    }

    public static func isPrivate(_ host: String) -> Bool {
        if host.hasPrefix("10.") || host.hasPrefix("192.168.") || host.hasPrefix("169.254.") { return true }
        if host.hasPrefix("172.") {
            let parts = host.split(separator: ".")
            if parts.count > 1, let second = Int(parts[1]), (16...31).contains(second) { return true }
        }
        let lower = host.lowercased()
        if lower.hasPrefix("fe80:") || lower.hasPrefix("fc") || lower.hasPrefix("fd") { return true }
        if host.hasPrefix("224.") || host.hasPrefix("239.") || lower.hasPrefix("ff0") { return true } // multicast
        return false
    }

    public static func isExternal(_ host: String) -> Bool {
        !(host == "*" || isLoopback(host) || isPrivate(host))
    }
}
