import Foundation

public enum RegionKind: String, Codable, Sendable, CaseIterable {
    case code
    case dataByte
    case dataWord
    case dataLong
    case text
    case jumpTable
    case copperList
    case structRegion
    case embeddedHunk

    public var displayName: String {
        switch self {
        case .code: "Code"
        case .dataByte: "Data (Byte)"
        case .dataWord: "Data (Word)"
        case .dataLong: "Data (Long)"
        case .text: "Text"
        case .jumpTable: "Jump Table"
        case .copperList: "Copper List"
        case .structRegion: "Struct"
        case .embeddedHunk: "Embedded Hunk"
        }
    }

    public var isCode: Bool { self == .code }
}

public struct RegionOverride: Identifiable, Hashable, Codable, Sendable {
    public let start: UInt32
    public let end: UInt32 // exclusive
    public let kind: RegionKind
    public let note: String?

    public var id: String { "\(start)-\(end)-\(kind.rawValue)" }
    public var length: Int { Int(end &- start) }

    public init(start: UInt32, end: UInt32, kind: RegionKind, note: String? = nil) {
        self.start = start
        self.end = end
        self.kind = kind
        self.note = note
    }
}

public enum JumpTableEntrySize: String, Codable, Sendable, CaseIterable {
    case byte
    case word
    case long

    public var byteCount: Int {
        switch self {
        case .byte: 1
        case .word: 2
        case .long: 4
        }
    }

    public var iraKeyword: String {
        switch self {
        case .byte: "JMPB"
        case .word: "JMPW"
        case .long: "JMPL"
        }
    }
}

public struct JumpTableDef: Identifiable, Hashable, Codable, Sendable {
    public let tableAddress: UInt32
    public let baseAddress: UInt32
    public let entrySize: JumpTableEntrySize
    public let count: Int

    public var id: UInt32 { tableAddress }

    public init(tableAddress: UInt32, baseAddress: UInt32, entrySize: JumpTableEntrySize, count: Int) {
        self.tableAddress = tableAddress
        self.baseAddress = baseAddress
        self.entrySize = entrySize
        self.count = count
    }
}

public struct EquDefinition: Identifiable, Hashable, Codable, Sendable {
    public let name: String
    public let value: UInt32
    public let comment: String?

    public var id: String { name }

    public init(name: String, value: UInt32, comment: String? = nil) {
        self.name = name
        self.value = value
        self.comment = comment
    }
}

public enum AnnotationIssueKind: String, Codable, Sendable {
    case orphanedLabel
    case orphanedComment
    case unresolvedIndirect
    case nonCanonicalEncoding
    case suspectRoot

    public var displayName: String {
        switch self {
        case .orphanedLabel: "Orphaned label"
        case .orphanedComment: "Orphaned comment"
        case .unresolvedIndirect: "Unresolved indirect call"
        case .nonCanonicalEncoding: "Non-canonical encoding"
        case .suspectRoot: "Suspect code root"
        }
    }
}

public struct AnnotationIssue: Identifiable, Hashable, Codable, Sendable {
    public let address: UInt32
    public let kind: AnnotationIssueKind
    public let message: String

    public var id: String { "\(address)-\(kind.rawValue)-\(message)" }

    public init(address: UInt32, kind: AnnotationIssueKind, message: String) {
        self.address = address
        self.kind = kind
        self.message = message
    }
}

public struct DisDeluxeProject: Codable, Sendable, Equatable {
    public static let currentSchemaVersion = 1

    public var schemaVersion: Int
    public var targetFileName: String
    public var targetSHA256: String
    public var targetKind: TargetKind
    public var machine: String
    public var baseAddress: UInt32
    public var entryPoints: [UInt32]
    public var regions: [RegionOverride]
    public var labels: [UInt32: String]
    public var comments: [UInt32: String]
    public var banners: [UInt32: String]
    public var jumpTables: [JumpTableDef]
    public var indirectTargets: [UInt32: [UInt32]]
    public var equs: [EquDefinition]

    public init(
        schemaVersion: Int = DisDeluxeProject.currentSchemaVersion,
        targetFileName: String,
        targetSHA256: String,
        targetKind: TargetKind,
        machine: String = "68000",
        baseAddress: UInt32,
        entryPoints: [UInt32],
        regions: [RegionOverride] = [],
        labels: [UInt32: String] = [:],
        comments: [UInt32: String] = [:],
        banners: [UInt32: String] = [:],
        jumpTables: [JumpTableDef] = [],
        indirectTargets: [UInt32: [UInt32]] = [:],
        equs: [EquDefinition] = []
    ) {
        self.schemaVersion = schemaVersion
        self.targetFileName = targetFileName
        self.targetSHA256 = targetSHA256
        self.targetKind = targetKind
        self.machine = machine
        self.baseAddress = baseAddress
        self.entryPoints = entryPoints
        self.regions = regions
        self.labels = labels
        self.comments = comments
        self.banners = banners
        self.jumpTables = jumpTables
        self.indirectTargets = indirectTargets
        self.equs = equs
    }

    public static func makeDefault(for image: TargetImage) -> DisDeluxeProject {
        var labels: [UInt32: String] = [:]
        if let hunk = image.hunkInfo {
            for sym in hunk.symbols {
                if sym.segment >= 0 && sym.segment < hunk.segments.count {
                    let addr = hunk.segments[sym.segment].baseAddress &+ sym.offset
                    labels[addr] = sym.name
                }
            }
        }
        return DisDeluxeProject(
            targetFileName: image.fileName,
            targetSHA256: image.sha256,
            targetKind: image.kind,
            machine: "68000",
            baseAddress: image.baseAddress,
            entryPoints: image.defaultEntryPoints,
            regions: [],
            labels: labels
        )
    }

    /// Non-destructively reclassifies `[range.lowerBound, range.upperBound)` to `kind`.
    /// Labels, comments, and banners are NEVER deleted.
    public mutating func reclassify(range: Range<UInt32>, to kind: RegionKind, note: String? = nil) {
        guard range.lowerBound < range.upperBound else { return }
        let newStart = range.lowerBound
        let newEnd = range.upperBound

        var updated: [RegionOverride] = []
        updated.reserveCapacity(regions.count + 2)

        for existing in regions {
            if existing.end <= newStart || existing.start >= newEnd {
                updated.append(existing)
            } else {
                if existing.start < newStart {
                    updated.append(RegionOverride(
                        start: existing.start,
                        end: newStart,
                        kind: existing.kind,
                        note: existing.note
                    ))
                }
                if existing.end > newEnd {
                    updated.append(RegionOverride(
                        start: newEnd,
                        end: existing.end,
                        kind: existing.kind,
                        note: existing.note
                    ))
                }
            }
        }

        updated.append(RegionOverride(start: newStart, end: newEnd, kind: kind, note: note))
        updated.sort { ($0.start, $0.end) < ($1.start, $1.end) }

        // Coalesce directly adjacent identical regions without notes
        var coalesced: [RegionOverride] = []
        for item in updated {
            if let last = coalesced.last,
               last.end == item.start,
               last.kind == item.kind,
               last.note == item.note {
                coalesced[coalesced.count - 1] = RegionOverride(
                    start: last.start,
                    end: item.end,
                    kind: last.kind,
                    note: last.note
                )
            } else {
                coalesced.append(item)
            }
        }
        regions = coalesced
    }

    public func regionOverride(at address: UInt32) -> RegionOverride? {
        regions.first { address >= $0.start && address < $0.end }
    }

    public mutating func setLabel(_ name: String?, at address: UInt32) {
        let trimmed = name?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if trimmed.isEmpty {
            labels.removeValue(forKey: address)
        } else {
            labels[address] = trimmed
        }
    }

    public mutating func setComment(_ text: String?, at address: UInt32) {
        let trimmed = text?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if trimmed.isEmpty {
            comments.removeValue(forKey: address)
        } else {
            comments[address] = trimmed
        }
    }

    public mutating func setBanner(_ text: String?, at address: UInt32) {
        let trimmed = text?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if trimmed.isEmpty {
            banners.removeValue(forKey: address)
        } else {
            banners[address] = trimmed
        }
    }

    public mutating func addIndirectTargets(_ targets: [UInt32], at callAddress: UInt32) {
        var existing = Set(indirectTargets[callAddress] ?? [])
        existing.formUnion(targets)
        indirectTargets[callAddress] = existing.sorted()
    }

    // MARK: - Codable with stable hex-string dictionary keys

    private enum CodingKeys: String, CodingKey {
        case schemaVersion, targetFileName, targetSHA256, targetKind, machine, baseAddress
        case entryPoints, regions, labels, comments, banners, jumpTables, indirectTargets, equs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        schemaVersion = try c.decode(Int.self, forKey: .schemaVersion)
        targetFileName = try c.decode(String.self, forKey: .targetFileName)
        targetSHA256 = try c.decode(String.self, forKey: .targetSHA256)
        targetKind = try c.decode(TargetKind.self, forKey: .targetKind)
        machine = try c.decode(String.self, forKey: .machine)
        baseAddress = try c.decode(UInt32.self, forKey: .baseAddress)
        entryPoints = try c.decode([UInt32].self, forKey: .entryPoints)
        regions = try c.decode([RegionOverride].self, forKey: .regions)
        jumpTables = try c.decode([JumpTableDef].self, forKey: .jumpTables)
        equs = try c.decode([EquDefinition].self, forKey: .equs)

        let rawLabels = try c.decode([String: String].self, forKey: .labels)
        labels = Self.decodeAddrDict(rawLabels)
        let rawComments = try c.decode([String: String].self, forKey: .comments)
        comments = Self.decodeAddrDict(rawComments)
        let rawBanners = try c.decode([String: String].self, forKey: .banners)
        banners = Self.decodeAddrDict(rawBanners)
        let rawIndirect = try c.decode([String: [UInt32]].self, forKey: .indirectTargets)
        var parsedIndirect: [UInt32: [UInt32]] = [:]
        for (k, v) in rawIndirect {
            if let addr = BinaryRead.parseHexOrDecimal(k) { parsedIndirect[addr] = v }
        }
        indirectTargets = parsedIndirect
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(schemaVersion, forKey: .schemaVersion)
        try c.encode(targetFileName, forKey: .targetFileName)
        try c.encode(targetSHA256, forKey: .targetSHA256)
        try c.encode(targetKind, forKey: .targetKind)
        try c.encode(machine, forKey: .machine)
        try c.encode(baseAddress, forKey: .baseAddress)
        try c.encode(entryPoints, forKey: .entryPoints)
        try c.encode(regions, forKey: .regions)
        try c.encode(jumpTables, forKey: .jumpTables)
        try c.encode(equs, forKey: .equs)
        try c.encode(Self.encodeAddrDict(labels), forKey: .labels)
        try c.encode(Self.encodeAddrDict(comments), forKey: .comments)
        try c.encode(Self.encodeAddrDict(banners), forKey: .banners)

        var ind: [String: [UInt32]] = [:]
        for (k, v) in indirectTargets {
            ind[String(format: "0x%06x", k)] = v
        }
        try c.encode(ind, forKey: .indirectTargets)
    }

    private static func decodeAddrDict(_ raw: [String: String]) -> [UInt32: String] {
        var out: [UInt32: String] = [:]
        for (k, v) in raw {
            if let addr = BinaryRead.parseHexOrDecimal(k) {
                out[addr] = v
            }
        }
        return out
    }

    private static func encodeAddrDict(_ dict: [UInt32: String]) -> [String: String] {
        var out: [String: String] = [:]
        for (k, v) in dict {
            out[String(format: "0x%06x", k)] = v
        }
        return out
    }

    // MARK: - Bundle Persistence (.disdeluxe directory)

    public func save(to bundleURL: URL) throws {
        try FileManager.default.createDirectory(at: bundleURL, withIntermediateDirectories: true)
        let projectFile = bundleURL.appendingPathComponent("project.json")
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(self)
        try data.write(to: projectFile, options: .atomic)
    }

    public static func load(from bundleURL: URL) throws -> DisDeluxeProject {
        var isDir: ObjCBool = false
        let fileURL: URL
        if FileManager.default.fileExists(atPath: bundleURL.path, isDirectory: &isDir), isDir.boolValue {
            fileURL = bundleURL.appendingPathComponent("project.json")
        } else {
            fileURL = bundleURL
        }
        let data = try Data(contentsOf: fileURL)
        return try JSONDecoder().decode(DisDeluxeProject.self, from: data)
    }
}
