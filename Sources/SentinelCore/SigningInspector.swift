import Foundation
import Security

/// Evaluates code signatures with the Security framework. Results are cached per file version.
public final class SigningInspector: @unchecked Sendable {
    private var cache: [String: (FileStamp, SigningInfo)] = [:]
    private let lock = NSLock()

    private let appleAnchor = SigningInspector.requirement("anchor apple")
    private let appStore = SigningInspector.requirement(
        "anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists")
    private let developerID = SigningInspector.requirement(
        "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists")
    private let notarized = SigningInspector.requirement("anchor apple generic and notarized")

    public init() {}

    /// Quick evaluation used during every scan (does not hash every resource in a bundle).
    public func inspect(path: String) -> SigningInfo {
        guard let stamp = FileStamp(path: path) else { return SigningInfo(status: .unknown, errorDescription: "File not found") }
        lock.lock()
        if let (cachedStamp, info) = cache[path], cachedStamp == stamp { lock.unlock(); return info }
        lock.unlock()

        let info = evaluate(path: path, flags: SecCSFlags(rawValue: kSecCSDoNotValidateResources))
        lock.lock(); cache[path] = (stamp, info); lock.unlock()
        return info
    }

    /// Full evaluation including all bundle resources. Slow for large apps — used for deep analysis only.
    public func inspectThoroughly(path: String) -> SigningInfo {
        evaluate(path: path, flags: SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate))
    }

    public func isNotarized(path: String) -> Bool {
        guard let code = staticCode(path), let req = notarized else { return false }
        return SecStaticCodeCheckValidity(code, [], req) == errSecSuccess
    }

    /// Checks that the *running* code of a process still matches a valid signature (detects in-memory tampering).
    public func validateRunningCode(pid: Int32) -> (valid: Bool, message: String) {
        var codeRef: SecCode?
        let attrs = [kSecGuestAttributePid as String: NSNumber(value: pid)] as CFDictionary
        let status = SecCodeCopyGuestWithAttributes(nil, attrs, [], &codeRef)
        guard status == errSecSuccess, let code = codeRef else {
            return (false, "Could not obtain code object: \(Self.message(status))")
        }
        let result = SecCodeCheckValidity(code, [], nil)
        return (result == errSecSuccess, result == errSecSuccess ? "Running code matches its signature" : Self.message(result))
    }

    /// Full signing dictionary for detailed reports (certificate chain, entitlements, flags).
    public func signingDetails(path: String) -> (certificates: [String], entitlements: [String: Any], flags: UInt32) {
        guard let code = staticCode(path) else { return ([], [:], 0) }
        var infoRef: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSRequirementInformation)
        guard SecCodeCopySigningInformation(code, flags, &infoRef) == errSecSuccess,
              let info = infoRef as? [String: Any] else { return ([], [:], 0) }
        let certs = (info[kSecCodeInfoCertificates as String] as? [SecCertificate] ?? [])
            .compactMap { SecCertificateCopySubjectSummary($0) as String? }
        let entitlements = info[kSecCodeInfoEntitlementsDict as String] as? [String: Any] ?? [:]
        let codeFlags = (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        return (certs, entitlements, codeFlags)
    }

    // MARK: - Private

    private func evaluate(path: String, flags: SecCSFlags) -> SigningInfo {
        guard let code = staticCode(path) else {
            return SigningInfo(status: .unknown, errorDescription: "Unable to open code object")
        }

        let validity = SecStaticCodeCheckValidity(code, flags, nil)
        if validity == errSecCSUnsigned {
            return SigningInfo(status: .unsigned)
        }

        var infoRef: CFDictionary?
        SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &infoRef)
        let info = infoRef as? [String: Any] ?? [:]
        let identifier = info[kSecCodeInfoIdentifier as String] as? String
        let teamID = info[kSecCodeInfoTeamIdentifier as String] as? String
        let codeFlags = (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        let authority = (info[kSecCodeInfoCertificates as String] as? [SecCertificate])?.first
            .flatMap { SecCertificateCopySubjectSummary($0) as String? }
        let hardened = codeFlags & 0x10000 != 0   // CS_RUNTIME
        let adHoc = codeFlags & 0x0002 != 0       // CS_ADHOC

        var result = SigningInfo(status: .otherSigned, identifier: identifier, teamID: teamID,
                                 authority: authority, hardenedRuntime: hardened)

        if validity != errSecSuccess {
            result.status = .invalid
            result.errorDescription = Self.message(validity)
        } else if adHoc {
            result.status = .adHoc
        } else if satisfies(code, appleAnchor) {
            result.status = .applePlatform
        } else if satisfies(code, appStore) {
            result.status = .appStore
        } else if satisfies(code, developerID) {
            result.status = .developerID
        }
        return result
    }

    private func staticCode(_ path: String) -> SecStaticCode? {
        var ref: SecStaticCode?
        let status = SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &ref)
        return status == errSecSuccess ? ref : nil
    }

    private func satisfies(_ code: SecStaticCode, _ requirement: SecRequirement?) -> Bool {
        guard let requirement else { return false }
        return SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSDoNotValidateResources), requirement) == errSecSuccess
    }

    private static func requirement(_ text: String) -> SecRequirement? {
        var req: SecRequirement?
        return SecRequirementCreateWithString(text as CFString, [], &req) == errSecSuccess ? req : nil
    }

    static func message(_ status: OSStatus) -> String {
        (SecCopyErrorMessageString(status, nil) as String?) ?? "OSStatus \(status)"
    }
}

/// Identifies a specific version of a file, so cached signing results and hashes can be reused.
struct FileStamp: Equatable {
    var size: UInt64
    var modified: TimeInterval
    var inode: UInt64

    init?(path: String) {
        var st = stat()
        guard stat(path, &st) == 0 else { return nil }
        size = UInt64(st.st_size)
        modified = TimeInterval(st.st_mtimespec.tv_sec) + TimeInterval(st.st_mtimespec.tv_nsec) / 1e9
        inode = UInt64(st.st_ino)
    }
}
