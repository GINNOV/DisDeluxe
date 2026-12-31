import CryptoKit
import Foundation

public enum TargetKind: String, Codable, Sendable, CaseIterable {
    case raw
    case hunk
    case adf
    case bpstate

    public var displayName: String {
        switch self {
        case .raw: "Raw Binary"
        case .hunk: "AmigaDOS Hunk"
        case .adf: "ADF Disk Image"
        case .bpstate: "AREK Snapshot"
        }
    }
}

public enum MemorySegmentKind: String, Codable, Sendable {
    case code
    case data
    case bss
    case chipRAM
    case diskTrack
    case raw
}

public struct MemorySegment: Identifiable, Hashable, Sendable {
    public let id: String
    public let name: String
    public let kind: MemorySegmentKind
    public let baseAddress: UInt32
    public let fileOffset: Int
    public let data: Data
    public let bssSize: Int
    public let memoryFlags: UInt32

    public init(
        id: String,
        name: String,
        kind: MemorySegmentKind,
        baseAddress: UInt32,
        fileOffset: Int,
        data: Data,
        bssSize: Int = 0,
        memoryFlags: UInt32 = 0
    ) {
        self.id = id
        self.name = name
        self.kind = kind
        self.baseAddress = baseAddress
        self.fileOffset = fileOffset
        self.data = data
        self.bssSize = bssSize
        self.memoryFlags = memoryFlags
    }

    public var byteCount: Int { data.count }
    public var totalSize: Int { data.count + bssSize }
    public var endAddress: UInt32 { baseAddress &+ UInt32(data.count) }
    public var endAddressIncludingBSS: UInt32 { baseAddress &+ UInt32(totalSize) }
}

public enum EmbeddedSignatureKind: Hashable, Sendable, Codable {
    case iffForm(String)
    case amigaHunk
    case syncWord4489
    case packer(String)

    public var displayName: String {
        switch self {
        case .iffForm(let formType): "IFF \(formType.trimmingCharacters(in: .whitespaces))"
        case .amigaHunk: "Embedded Hunk"
        case .syncWord4489: "Disk Sync ($4489)"
        case .packer(let name): "Packer (\(name))"
        }
    }
}

public struct EmbeddedSignature: Identifiable, Hashable, Sendable, Codable {
    public let kind: EmbeddedSignatureKind
    public let fileOffset: Int
    public let address: UInt32?
    public let detail: String

    public var id: String { "\(fileOffset)-\(kind.displayName)" }

    public init(kind: EmbeddedSignatureKind, fileOffset: Int, address: UInt32?, detail: String) {
        self.kind = kind
        self.fileOffset = fileOffset
        self.address = address
        self.detail = detail
    }
}

public struct TargetImage: Sendable {
    public let sourceURL: URL?
    public let fileName: String
    public let kind: TargetKind
    public let sha256: String
    public let rawBytes: Data
    public let baseAddress: UInt32
    public let defaultEntryPoints: [UInt32]
    public let segments: [MemorySegment]
    public let signatures: [EmbeddedSignature]
    public let adfInfo: ADFInventory?
    public let hunkInfo: HunkInventory?
    public let bpState: BPStateSnapshot?

    public init(
        sourceURL: URL?,
        fileName: String,
        kind: TargetKind,
        sha256: String? = nil,
        rawBytes: Data,
        baseAddress: UInt32,
        defaultEntryPoints: [UInt32],
        segments: [MemorySegment],
        signatures: [EmbeddedSignature] = [],
        adfInfo: ADFInventory? = nil,
        hunkInfo: HunkInventory? = nil,
        bpState: BPStateSnapshot? = nil
    ) {
        self.sourceURL = sourceURL
        self.fileName = fileName
        self.kind = kind
        self.sha256 = sha256 ?? Self.sha256Hex(rawBytes)
        self.rawBytes = rawBytes
        self.baseAddress = baseAddress
        self.defaultEntryPoints = defaultEntryPoints
        self.segments = segments
        self.signatures = signatures
        self.adfInfo = adfInfo
        self.hunkInfo = hunkInfo
        self.bpState = bpState
    }

    public var endAddress: UInt32 {
        segments.map(\.endAddress).max() ?? (baseAddress &+ UInt32(rawBytes.count))
    }

    public var mappedByteCount: Int {
        if kind == .hunk, let last = segments.last {
            return Int(last.endAddress &- baseAddress)
        }
        return rawBytes.count
    }

    /// Flat bytes representing the primary loadable image for round-trip comparison.
    public var roundTripReferenceBytes: Data {
        switch kind {
        case .raw, .adf, .bpstate:
            return rawBytes
        case .hunk:
            return rawBytes
        }
    }

    public func fileOffset(forAddress address: UInt32) -> Int? {
        for seg in segments {
            if address >= seg.baseAddress && address < seg.endAddress {
                return seg.fileOffset + Int(address &- seg.baseAddress)
            }
        }
        return nil
    }

    public func address(forFileOffset offset: Int) -> UInt32? {
        for seg in segments {
            if offset >= seg.fileOffset && offset < seg.fileOffset + seg.data.count {
                return seg.baseAddress &+ UInt32(offset - seg.fileOffset)
            }
        }
        return nil
    }

    public func containsAddress(_ address: UInt32) -> Bool {
        for seg in segments {
            if address >= seg.baseAddress && address < seg.endAddress {
                return true
            }
        }
        return false
    }

    public func segment(containing address: UInt32) -> MemorySegment? {
        segments.first { address >= $0.baseAddress && address < $0.endAddress }
    }

    public func readUInt8(atAddress address: UInt32) -> UInt8? {
        guard let seg = segment(containing: address) else { return nil }
        let idx = Int(address &- seg.baseAddress)
        return seg.data[seg.data.startIndex + idx]
    }

    public func readUInt16(atAddress address: UInt32) -> UInt16? {
        guard let seg = segment(containing: address) else { return nil }
        let idx = Int(address &- seg.baseAddress)
        guard idx + 2 <= seg.data.count else { return nil }
        let s = seg.data.startIndex + idx
        return (UInt16(seg.data[s]) << 8) | UInt16(seg.data[s + 1])
    }

    public func readUInt32(atAddress address: UInt32) -> UInt32? {
        guard let seg = segment(containing: address) else { return nil }
        let idx = Int(address &- seg.baseAddress)
        guard idx + 4 <= seg.data.count else { return nil }
        let s = seg.data.startIndex + idx
        return (UInt32(seg.data[s]) << 24)
            | (UInt32(seg.data[s + 1]) << 16)
            | (UInt32(seg.data[s + 2]) << 8)
            | UInt32(seg.data[s + 3])
    }

    public func slice(address: UInt32, length: Int) -> Data? {
        guard length >= 0 else { return nil }
        if length == 0 { return Data() }
        guard let seg = segment(containing: address) else { return nil }
        let idx = Int(address &- seg.baseAddress)
        guard idx + length <= seg.data.count else { return nil }
        let start = seg.data.startIndex + idx
        return Data(seg.data[start..<(start + length)])
    }

    public static func sha256Hex(_ data: Data) -> String {
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}

public enum BinaryRead {
    @inline(__always)
    public static func u16BE(_ data: Data, at offset: Int) -> UInt16? {
        guard offset >= 0, offset + 2 <= data.count else { return nil }
        let s = data.startIndex + offset
        return (UInt16(data[s]) << 8) | UInt16(data[s + 1])
    }

    @inline(__always)
    public static func u32BE(_ data: Data, at offset: Int) -> UInt32? {
        guard offset >= 0, offset + 4 <= data.count else { return nil }
        let s = data.startIndex + offset
        return (UInt32(data[s]) << 24)
            | (UInt32(data[s + 1]) << 16)
            | (UInt32(data[s + 2]) << 8)
            | UInt32(data[s + 3])
    }

    public static func asciiString(_ data: Data, at offset: Int, length: Int) -> String? {
        guard offset >= 0, length >= 0, offset + length <= data.count else { return nil }
        let s = data.startIndex + offset
        let bytes = data[s..<(s + length)]
        return String(bytes: bytes, encoding: .ascii)
    }

    public static func formatHex(_ value: UInt32, minDigits: Int = 6) -> String {
        String(format: "$%0\(minDigits)X", value)
    }

    public static func parseHexOrDecimal(_ text: String) -> UInt32? {
        var trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return nil }
        if trimmed.hasPrefix("$") {
            trimmed.removeFirst()
            return UInt32(trimmed, radix: 16)
        }
        if trimmed.hasPrefix("0x") || trimmed.hasPrefix("0X") {
            return UInt32(trimmed.dropFirst(2), radix: 16)
        }
        return UInt32(trimmed, radix: 10)
    }

    public static func shannonEntropy(_ data: Data) -> Double {
        guard !data.isEmpty else { return 0.0 }
        var counts = [Int](repeating: 0, count: 256)
        for byte in data {
            counts[Int(byte)] += 1
        }
        let total = Double(data.count)
        var entropy = 0.0
        for count in counts where count > 0 {
            let p = Double(count) / total
            entropy -= p * log2(p)
        }
        return entropy
    }
}

public enum TargetLoaderError: LocalizedError, Sendable {
    case unsupportedFormat(String)
    case corruptedData(String)
    case missingFile(String)

    public var errorDescription: String? {
        switch self {
        case .unsupportedFormat(let msg): msg
        case .corruptedData(let msg): msg
        case .missingFile(let msg): msg
        }
    }
}

public enum TargetLoader {
    public static func load(
        url: URL,
        rawBaseAddress: UInt32 = 0x0003_0000,
        rawEntryPoints: [UInt32]? = nil
    ) throws -> TargetImage {
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir) else {
            throw TargetLoaderError.missingFile("File not found: \(url.path)")
        }
        if isDir.boolValue {
            let chipURL = url.appendingPathComponent("chip.bin")
            if FileManager.default.fileExists(atPath: chipURL.path) {
                return try BPStateLoader.load(directoryURL: url)
            }
            throw TargetLoaderError.unsupportedFormat("Unsupported directory: \(url.lastPathComponent)")
        }

        let ext = url.pathExtension.lowercased()
        let data = try Data(contentsOf: url)
        if ext == "uss" || UAESnapshotLoader.isUAESnapshot(data) {
            return try UAESnapshotLoader.load(data: data, fileName: url.lastPathComponent, sourceURL: url)
        }
        if ext == "adf" || data.count == ADFLoader.ddSize || data.count == ADFLoader.hdSize {
            return try ADFLoader.load(data: data, fileName: url.lastPathComponent, sourceURL: url)
        }
        if AmigaHunkLoader.isHunkFile(data) {
            return try AmigaHunkLoader.load(
                data: data,
                fileName: url.lastPathComponent,
                sourceURL: url,
                baseAddress: rawBaseAddress
            )
        }
        return RawBinaryLoader.load(
            data: data,
            fileName: url.lastPathComponent,
            sourceURL: url,
            baseAddress: rawBaseAddress,
            entryPoints: rawEntryPoints
        )
    }
}
