import CryptoKit
import Foundation

/// Hashing and file metadata helpers.
public final class FileInspector: @unchecked Sendable {
    private var hashCache: [String: (FileStamp, String)] = [:]
    private let lock = NSLock()

    public init() {}

    public func sha256(path: String) -> String? {
        guard let stamp = FileStamp(path: path) else { return nil }
        lock.lock()
        if let (cached, hash) = hashCache[path], cached == stamp { lock.unlock(); return hash }
        lock.unlock()

        guard let hash = Self.hash(path: path) else { return nil }
        lock.lock(); hashCache[path] = (stamp, hash); lock.unlock()
        return hash
    }

    /// SHA-256 of a file, read through one reused buffer.
    ///
    /// `FileHandle.readData` returns autoreleased objects, which a scan's worker threads do not
    /// release until they finish — so hashing large binaries that way kept whole files in memory.
    static func hash(path: String) -> String? {
        let fd = open(path, O_RDONLY)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        let size = 256 * 1024
        let buffer = UnsafeMutableRawPointer.allocate(byteCount: size, alignment: 16)
        defer { buffer.deallocate() }

        var hasher = SHA256()
        while true {
            let count = read(fd, buffer, size)
            if count == 0 { break }
            if count < 0 {
                if errno == EINTR { continue }
                return nil
            }
            hasher.update(bufferPointer: UnsafeRawBufferPointer(start: buffer, count: count))
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    public static func exists(_ path: String) -> Bool {
        FileManager.default.fileExists(atPath: path)
    }

    /// Raw value of an extended attribute, if present.
    public static func extendedAttribute(_ name: String, path: String) -> Data? {
        let size = getxattr(path, name, nil, 0, 0, 0)
        guard size > 0 else { return nil }
        var data = Data(count: size)
        let read = data.withUnsafeMutableBytes { getxattr(path, name, $0.baseAddress, size, 0, 0) }
        return read > 0 ? data.prefix(read) : nil
    }

    /// Gatekeeper quarantine flag: set on files that were downloaded from the internet.
    public static func quarantineInfo(path: String) -> String? {
        extendedAttribute("com.apple.quarantine", path: path).map { String(decoding: $0, as: UTF8.self) }
    }

    /// URLs the file was downloaded from (Safari/Chrome/curl set this), if recorded.
    public static func whereFroms(path: String) -> [String] {
        guard let data = extendedAttribute("com.apple.metadata:kMDItemWhereFroms", path: path),
              let list = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String] else { return [] }
        return list.filter { !$0.isEmpty }
    }

    /// For ".../Foo.app/Contents/MacOS/Foo" returns ".../Foo.app"; otherwise nil.
    public static func bundlePath(forExecutable path: String) -> String? {
        guard let range = path.range(of: ".app/Contents/MacOS/", options: .backwards) else { return nil }
        return String(path[..<range.lowerBound]) + ".app"
    }
}
