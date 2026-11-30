import Darwin
import Foundation

/// Enforcement actions. Anything that touches another user's process or a system location
/// falls back to the macOS administrator prompt.
public enum ProcessActions {
    public struct Outcome: Sendable {
        public var success: Bool
        public var message: String
        public var newPath: String? = nil
    }

    // MARK: Signals

    /// SIGTERM, then SIGKILL if the process is still alive after `grace` seconds.
    public static func terminate(pid: Int32, grace: TimeInterval = 2) -> Outcome {
        if kill(pid, SIGTERM) != 0 {
            if errno == ESRCH { return Outcome(success: true, message: "Process \(pid) had already exited") }
            if errno == EPERM {
                let r = Shell.runAsAdmin("/bin/kill -TERM \(pid); sleep \(Int(grace)); /bin/kill -KILL \(pid) 2>/dev/null; true")
                return Outcome(success: r.succeeded && !isAlive(pid),
                               message: r.succeeded ? "Terminated \(pid) with administrator rights" : "Admin kill failed: \(r.stderr)")
            }
        }
        let deadline = Date().addingTimeInterval(grace)
        while Date() < deadline && isAlive(pid) { usleep(100_000) }
        if isAlive(pid) { kill(pid, SIGKILL); usleep(200_000) }
        return Outcome(success: !isAlive(pid), message: isAlive(pid) ? "Process \(pid) is still running" : "Terminated \(pid)")
    }

    public static func suspend(pid: Int32) -> Outcome { signal(pid, SIGSTOP, "Suspended") }
    public static func resume(pid: Int32) -> Outcome { signal(pid, SIGCONT, "Resumed") }

    public static func isAlive(_ pid: Int32) -> Bool {
        kill(pid, 0) == 0 || errno == EPERM
    }

    private static func signal(_ pid: Int32, _ sig: Int32, _ verb: String) -> Outcome {
        if kill(pid, sig) == 0 { return Outcome(success: true, message: "\(verb) \(pid)") }
        if errno == EPERM {
            let r = Shell.runAsAdmin("/bin/kill -\(sig) \(pid)")
            return Outcome(success: r.succeeded, message: r.succeeded ? "\(verb) \(pid) (admin)" : r.stderr)
        }
        return Outcome(success: false, message: String(cString: strerror(errno)))
    }

    // MARK: Network

    /// Registers the app with the macOS Application Firewall and blocks its *incoming* connections.
    /// Note: the built-in firewall does not filter outbound traffic; blacklisted processes are
    /// stopped by the monitor's auto-kill instead.
    public static func blockIncoming(path: String) -> Outcome {
        let target = FileInspector.bundlePath(forExecutable: path) ?? path
        let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        let q = Shell.quote(target)
        let r = Shell.runAsAdmin("\(fw) --setglobalstate on >/dev/null; \(fw) --add \(q) >/dev/null; \(fw) --blockapp \(q)")
        return Outcome(success: r.succeeded, message: r.succeeded ? "Firewall blocks incoming connections for \(target)" : "Firewall change failed: \(r.stderr)")
    }

    public static func unblockIncoming(path: String) -> Outcome {
        let target = FileInspector.bundlePath(forExecutable: path) ?? path
        let r = Shell.runAsAdmin("/usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp \(Shell.quote(target))")
        return Outcome(success: r.succeeded, message: r.succeeded ? "Firewall unblocked \(target)" : r.stderr)
    }

    // MARK: Files

    public static var quarantineDirectory: URL {
        Ledger.defaultDirectory.appendingPathComponent("Quarantine", isDirectory: true)
    }

    /// Moves the executable (or its whole .app bundle) into the quarantine folder and strips
    /// execute permissions so it cannot be relaunched.
    public static func quarantine(path: String) -> Outcome {
        let source = FileInspector.bundlePath(forExecutable: path) ?? path
        let fm = FileManager.default
        try? fm.createDirectory(at: quarantineDirectory, withIntermediateDirectories: true)
        let stamp = ISO8601DateFormatter().string(from: Date()).replacingOccurrences(of: ":", with: "-")
        let dest = quarantineDirectory.appendingPathComponent("\(stamp)_\((source as NSString).lastPathComponent)").path

        let disarm = "/bin/chmod -R a-x \(Shell.quote(dest)) && /bin/chmod -R u+rwX \(Shell.quote(dest))"
        do {
            try fm.moveItem(atPath: source, toPath: dest)
            _ = Shell.run("/bin/sh", ["-c", disarm])
            return Outcome(success: true, message: "Moved to quarantine", newPath: dest)
        } catch {
            let user = NSUserName()
            let r = Shell.runAsAdmin("/bin/mv \(Shell.quote(source)) \(Shell.quote(dest)) && /usr/sbin/chown -R \(Shell.quote(user)) \(Shell.quote(dest)) && \(disarm)")
            return Outcome(success: r.succeeded, message: r.succeeded ? "Moved to quarantine (admin)" : "Quarantine failed: \(r.stderr)",
                           newPath: r.succeeded ? dest : nil)
        }
    }

    /// Moves a quarantined item back to its original location (execute bits restored on the main binary).
    public static func restore(quarantined: String, to original: String) -> Outcome {
        let target = FileInspector.bundlePath(forExecutable: original) ?? original
        let cmd = "/bin/mv \(Shell.quote(quarantined)) \(Shell.quote(target)) && /bin/chmod +x \(Shell.quote(original))"
        let r = Shell.run("/bin/sh", ["-c", cmd])
        if r.succeeded { return Outcome(success: true, message: "Restored to \(target)", newPath: target) }
        let admin = Shell.runAsAdmin(cmd)
        return Outcome(success: admin.succeeded, message: admin.succeeded ? "Restored (admin)" : admin.stderr, newPath: target)
    }

    /// Unloads a LaunchAgent/LaunchDaemon and moves its plist to quarantine, so it no longer starts at login/boot.
    public static func disablePersistence(plist: String) -> Outcome {
        let fm = FileManager.default
        try? fm.createDirectory(at: quarantineDirectory, withIntermediateDirectories: true)
        let dest = quarantineDirectory.appendingPathComponent((plist as NSString).lastPathComponent + ".disabled").path
        let isUserAgent = plist.hasPrefix(NSHomeDirectory())
        if isUserAgent {
            _ = Shell.run("/bin/launchctl", ["bootout", "gui/\(getuid())", plist])
            do {
                try fm.moveItem(atPath: plist, toPath: dest)
                return Outcome(success: true, message: "Disabled \(plist)", newPath: dest)
            } catch {
                return Outcome(success: false, message: error.localizedDescription)
            }
        }
        let domain = plist.contains("LaunchDaemons") ? "system" : "gui/\(getuid())"
        let r = Shell.runAsAdmin("/bin/launchctl bootout \(domain) \(Shell.quote(plist)) 2>/dev/null; /bin/mv \(Shell.quote(plist)) \(Shell.quote(dest))")
        return Outcome(success: r.succeeded, message: r.succeeded ? "Disabled \(plist)" : r.stderr, newPath: dest)
    }
}
