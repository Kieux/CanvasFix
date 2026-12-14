import Foundation
import Darwin

/// Direct hooks into the linked hotd0g sandbox-escape shim.
///
/// The original build looked the PoC entry points up with dlsym(RTLD_DEFAULT),
/// but the Release binary does not export them in its dynamic symbol table,
/// so the lookup found nothing on device. Calling the C functions directly
/// through the bridging header keeps them linked and callable.
enum EscapeBridge {

    static var linked: [String] {
        ["hd_connect", "hd_grant", "hd_fid_grant", "hd_photos_grant"]
    }

    static var isAvailable: Bool { true }

    static func grant(path: String, force: Bool = false) -> [String] {
        var log: [String] = []

        _ = hd_connect()
        log.append("hd_connect()")

        log.append("hd_grant -> \(describe(hd_grant(path)))")

        if force || !canRead(path) || !canWrite(path) {
            log.append("hd_fid_grant -> \(describe(hd_fid_grant(path)))")
        }
        if force || !canRead(path) || !canWrite(path) {
            log.append("hd_photos_grant -> \(describe(hd_photos_grant(path)))")
        }

        log.append(contentsOf: statusLines(for: path))
        return log
    }

    private static func describe(_ dictionary: NSDictionary?) -> String {
        guard let dictionary else { return "(no result)" }
        let fields = ["ok", "stage", "error", "detail", "tokenClass", "handle",
                      "gainedAccess", "resolvedPath", "resolved", "writable"]

        var parts: [String] = []
        for key in fields {
            guard let value = dictionary.object(forKey: key) else { continue }
            parts.append("\(key)=\(value)")
        }
        return parts.isEmpty ? "(empty dictionary)" : parts.joined(separator: " ")
    }

    static func statusLines(for path: String) -> [String] {
        var out: [String] = []
        out.append("readable: \(canRead(path) ? "yes" : "no")")
        out.append("writable: \(canWrite(path) ? "yes" : "no")")
        if let err = accessError(path, R_OK) {
            out.append("R_OK -> \(err)")
        }
        return out
    }

    static func exists(_ path: String) -> Bool {
        path.withCString { access($0, F_OK) } == 0
    }

    static func canRead(_ path: String) -> Bool {
        path.withCString { access($0, R_OK) } == 0
    }

    static func canWrite(_ path: String) -> Bool {
        path.withCString { access($0, W_OK) } == 0
    }

    static func accessError(_ path: String, _ mode: Int32) -> String? {
        errno = 0
        let result = path.withCString { access($0, mode) }
        if result == 0 { return nil }
        let code = errno
        return "errno \(code): \(String(cString: strerror(code)))"
    }
}
