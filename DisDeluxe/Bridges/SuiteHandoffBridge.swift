import AppKit
import DisDeluxeCore
import Foundation

@MainActor
enum SuiteHandoffBridge {
    static let amigaPlaygroundBundleID = "GINNOV.AmigaPlayground"
    static let ripDeluxeBundleID = "GINNOV.RipDeluxe"
    static let adFinderBundleID = "com.theblifemovement.ADFinder"
    static let vAmigaBundleID = "com.dirkwhoffmann.vAmiga"
    static let defaultVAmigaPath = "/Applications/vAmiga.app/Contents/MacOS/vAmiga"

    static var isAmigaPlaygroundInstalled: Bool {
        NSWorkspace.shared.urlForApplication(withBundleIdentifier: amigaPlaygroundBundleID) != nil
    }

    static var isRipDeluxeInstalled: Bool {
        NSWorkspace.shared.urlForApplication(withBundleIdentifier: ripDeluxeBundleID) != nil
    }

    static var isADFinderInstalled: Bool {
        NSWorkspace.shared.urlForApplication(withBundleIdentifier: adFinderBundleID) != nil
    }

    static var vAmigaAppURL: URL? {
        if let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: vAmigaBundleID) {
            return url
        }
        let fallback = URL(fileURLWithPath: "/Applications/vAmiga.app")
        return FileManager.default.fileExists(atPath: fallback.path) ? fallback : nil
    }

    static func openInAmigaPlayground(assemblyText: String, suggestedName: String) -> Result<URL, Error> {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DisDeluxeHandoff-\(UUID().uuidString)", isDirectory: true)
        let fileURL = dir.appendingPathComponent("\(safeName(suggestedName)).s")
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            try assemblyText.write(to: fileURL, atomically: true, encoding: .utf8)
        } catch {
            return .failure(error)
        }

        if let appURL = NSWorkspace.shared.urlForApplication(withBundleIdentifier: amigaPlaygroundBundleID) {
            let config = NSWorkspace.OpenConfiguration()
            config.activates = true
            NSWorkspace.shared.open([fileURL], withApplicationAt: appURL, configuration: config)
        } else {
            NSWorkspace.shared.activateFileViewerSelecting([fileURL])
        }
        return .success(fileURL)
    }

    static func openInRipDeluxe(
        image: TargetImage,
        address: UInt32,
        length: Int,
        name: String,
        copperLists: [CopperListReport]
    ) -> Result<RipDeluxeHandoffResult, Error> {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DisDeluxeHandoff-\(UUID().uuidString)", isDirectory: true)
        do {
            let result = try SuiteHandoffExporter.exportForRipDeluxe(
                image: image,
                address: address,
                length: length,
                name: safeName(name),
                outputDirectory: dir,
                copperLists: copperLists
            )
            if let appURL = NSWorkspace.shared.urlForApplication(withBundleIdentifier: ripDeluxeBundleID) {
                let config = NSWorkspace.OpenConfiguration()
                config.activates = true
                NSWorkspace.shared.open([result.binaryURL], withApplicationAt: appURL, configuration: config)
            } else {
                NSWorkspace.shared.activateFileViewerSelecting([result.binaryURL, result.manifestURL])
            }
            return .success(result)
        } catch {
            return .failure(error)
        }
    }

    static func openInADFinder(url: URL) {
        if let appURL = NSWorkspace.shared.urlForApplication(withBundleIdentifier: adFinderBundleID) {
            let config = NSWorkspace.OpenConfiguration()
            config.activates = true
            NSWorkspace.shared.open([url], withApplicationAt: appURL, configuration: config)
        } else {
            NSWorkspace.shared.activateFileViewerSelecting([url])
        }
    }

    private static func safeName(_ raw: String) -> String {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "_-"))
        let cleaned = String(raw.unicodeScalars.map { allowed.contains($0) ? Character($0) : "_" })
            .trimmingCharacters(in: CharacterSet(charactersIn: "_"))
        return cleaned.isEmpty ? "disdeluxe_export" : cleaned
    }
}
