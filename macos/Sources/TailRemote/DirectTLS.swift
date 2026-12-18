import Foundation
import Network
import Security

/// Self-signed TLS identity for the Direct Network listener, so browsers get a secure context
/// (needed for microphone access). Generated once with the system openssl and reused.
enum DirectTLS {
    /// Set TAILREMOTE_DIRECT_TLS=0 to keep the Direct listener on plain HTTP.
    static let enabled: Bool = ProcessInfo.processInfo.environment["TAILREMOTE_DIRECT_TLS"] != "0"
    static var scheme: String { enabled ? "https" : "http" }

    private static let passphrase = "tailremote-direct"

    static func identity() -> sec_identity_t? {
        guard enabled else { return nil }
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("TailRemote", isDirectory: true)
        try? FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
        let p12 = support.appendingPathComponent("direct-tls.p12")
        if !FileManager.default.fileExists(atPath: p12.path), !generate(into: support, p12: p12) { return nil }
        return load(p12)
    }

    private static func load(_ p12: URL) -> sec_identity_t? {
        guard let data = try? Data(contentsOf: p12) else { return nil }
        var items: CFArray?
        let status = SecPKCS12Import(data as CFData, [kSecImportExportPassphrase as String: passphrase] as CFDictionary, &items)
        guard status == errSecSuccess,
              let first = (items as? [[String: Any]])?.first,
              let any = first[kSecImportItemIdentity as String] else { return nil }
        let identity = any as! SecIdentity
        return sec_identity_create(identity)
    }

    private static func generate(into dir: URL, p12: URL) -> Bool {
        let key = dir.appendingPathComponent("direct-tls.key").path
        let crt = dir.appendingPathComponent("direct-tls.crt").path
        let steps: [[String]] = [
            ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-keyout", key, "-out", crt, "-days", "3650", "-subj", "/CN=TailRemote",
             "-addext", "subjectAltName=DNS:tailremote.local,DNS:localhost"],
            ["pkcs12", "-export", "-inkey", key, "-in", crt, "-out", p12.path, "-passout", "pass:\(passphrase)"],
        ]
        for args in steps {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
            proc.arguments = args
            proc.standardOutput = FileHandle.nullDevice
            proc.standardError = FileHandle.nullDevice
            do { try proc.run() } catch { return false }
            proc.waitUntilExit()
            if proc.terminationStatus != 0 { return false }
        }
        try? FileManager.default.removeItem(atPath: key)
        return true
    }
}
