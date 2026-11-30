import Darwin
import Foundation

/// Low-level process enumeration through libproc and sysctl.
public enum ProcessEnumerator {
    public struct BasicInfo: Sendable {
        public var pid: Int32
        public var ppid: Int32
        public var uid: UInt32
        public var name: String
        public var startTime: Date?
    }

    public static func allPIDs() -> [Int32] {
        let estimate = proc_listallpids(nil, 0)
        guard estimate > 0 else { return [] }
        var pids = [pid_t](repeating: 0, count: Int(estimate) + 128)
        let count = pids.withUnsafeMutableBufferPointer { buf in
            proc_listallpids(buf.baseAddress, Int32(buf.count * MemoryLayout<pid_t>.size))
        }
        guard count > 0 else { return [] }
        return pids.prefix(Int(count)).filter { $0 > 0 }
    }

    public static func basicInfo(_ pid: Int32) -> BasicInfo? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        var name = cString(fromTuple: info.pbi_name)
        if name.isEmpty { name = cString(fromTuple: info.pbi_comm) }
        let start = info.pbi_start_tvsec > 0 ? Date(timeIntervalSince1970: TimeInterval(info.pbi_start_tvsec)) : nil
        return BasicInfo(pid: pid, ppid: Int32(info.pbi_ppid), uid: info.pbi_uid, name: name, startTime: start)
    }

    public static func executablePath(_ pid: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else { return nil }
        return String(cString: buffer)
    }

    /// Reads argv and environment through KERN_PROCARGS2.
    /// Succeeds for processes of the current user (or all processes when running as root).
    public static func argumentsAndEnvironment(_ pid: Int32) -> (arguments: [String], environment: [String])? {
        var argMax: Int32 = 0
        var argMaxSize = MemoryLayout<Int32>.size
        var argMaxMib: [Int32] = [CTL_KERN, KERN_ARGMAX]
        guard sysctl(&argMaxMib, 2, &argMax, &argMaxSize, nil, 0) == 0, argMax > 0 else { return nil }

        var buffer = [UInt8](repeating: 0, count: Int(argMax))
        var size = buffer.count
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return nil }

        let argc = buffer.withUnsafeBytes { $0.load(as: Int32.self) }
        var index = MemoryLayout<Int32>.size

        // Skip the saved exec path and the NUL padding after it.
        while index < size, buffer[index] != 0 { index += 1 }
        while index < size, buffer[index] == 0 { index += 1 }

        func nextString() -> String? {
            guard index < size else { return nil }
            let start = index
            while index < size, buffer[index] != 0 { index += 1 }
            let s = String(decoding: buffer[start..<index], as: UTF8.self)
            index += 1
            return s
        }

        var args: [String] = []
        for _ in 0..<max(0, argc) {
            guard let s = nextString() else { break }
            args.append(s)
        }
        var env: [String] = []
        while let s = nextString(), !s.isEmpty { env.append(s) }
        return (args, env)
    }

    private static var userCache: [UInt32: String] = [:]
    private static let userLock = NSLock()

    public static func userName(_ uid: UInt32) -> String {
        userLock.lock(); defer { userLock.unlock() }
        if let cached = userCache[uid] { return cached }
        let name = getpwuid(uid).flatMap { String(cString: $0.pointee.pw_name) } ?? String(uid)
        userCache[uid] = name
        return name
    }

    private static func cString<T>(fromTuple tuple: T) -> String {
        withUnsafeBytes(of: tuple) { raw in
            String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
        }
    }
}
