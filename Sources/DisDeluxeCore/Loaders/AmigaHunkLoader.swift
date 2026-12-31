import Foundation

public struct HunkRelocation: Hashable, Codable, Sendable {
    public let sourceSegment: Int
    public let targetSegment: Int
    public let offset: Int

    public init(sourceSegment: Int, targetSegment: Int, offset: Int) {
        self.sourceSegment = sourceSegment
        self.targetSegment = targetSegment
        self.offset = offset
    }
}

public struct HunkSymbol: Hashable, Codable, Sendable {
    public let segment: Int
    public let name: String
    public let offset: UInt32

    public init(segment: Int, name: String, offset: UInt32) {
        self.segment = segment
        self.name = name
        self.offset = offset
    }
}

public struct HunkSegmentInfo: Identifiable, Hashable, Codable, Sendable {
    public let index: Int
    public let name: String?
    public let kind: MemorySegmentKind
    public let declaredSize: Int
    public let payloadFileOffset: Int
    public let payloadSize: Int
    public let bssSize: Int
    public let memoryFlags: UInt32
    public let baseAddress: UInt32

    public var id: Int { index }

    public init(
        index: Int,
        name: String?,
        kind: MemorySegmentKind,
        declaredSize: Int,
        payloadFileOffset: Int,
        payloadSize: Int,
        bssSize: Int,
        memoryFlags: UInt32,
        baseAddress: UInt32
    ) {
        self.index = index
        self.name = name
        self.kind = kind
        self.declaredSize = declaredSize
        self.payloadFileOffset = payloadFileOffset
        self.payloadSize = payloadSize
        self.bssSize = bssSize
        self.memoryFlags = memoryFlags
        self.baseAddress = baseAddress
    }
}

public struct HunkInventory: Sendable, Hashable, Codable {
    public let residentLibraries: [String]
    public let firstHunk: Int
    public let lastHunk: Int
    public let segments: [HunkSegmentInfo]
    public let relocations: [HunkRelocation]
    public let symbols: [HunkSymbol]

    public var segmentCount: Int { segments.count }
}

public enum AmigaHunkLoader {
    private static let hunkHeader: UInt32 = 0x0000_03F3
    private static let hunkName: UInt32 = 0x0000_03E8
    private static let hunkCode: UInt32 = 0x0000_03E9
    private static let hunkData: UInt32 = 0x0000_03EA
    private static let hunkBSS: UInt32 = 0x0000_03EB
    private static let hunkReloc32: UInt32 = 0x0000_03EC
    private static let hunkSymbol: UInt32 = 0x0000_03F0
    private static let hunkDebug: UInt32 = 0x0000_03F1
    private static let hunkEnd: UInt32 = 0x0000_03F2
    private static let hunkReloc32Short: UInt32 = 0x0000_03FC

    public static func isHunkFile(_ data: Data) -> Bool {
        BinaryRead.u32BE(data, at: 0) == hunkHeader
    }

    public static func load(
        data: Data,
        fileName: String,
        sourceURL: URL? = nil,
        baseAddress: UInt32 = 0x0001_0000
    ) throws -> TargetImage {
        guard data.count >= 20 else {
            throw TargetLoaderError.corruptedData("Truncated AmigaDOS HUNK header.")
        }

        var cursor = 0
        func readLong(_ context: String) throws -> UInt32 {
            guard let v = BinaryRead.u32BE(data, at: cursor) else {
                throw TargetLoaderError.corruptedData("Truncated HUNK data while reading \(context).")
            }
            cursor += 4
            return v
        }

        func readShort(_ context: String) throws -> UInt16 {
            guard let v = BinaryRead.u16BE(data, at: cursor) else {
                throw TargetLoaderError.corruptedData("Truncated HUNK data while reading \(context).")
            }
            cursor += 2
            return v
        }

        guard try readLong("magic") == hunkHeader else {
            throw TargetLoaderError.unsupportedFormat("Missing HUNK_HEADER ($000003F3).")
        }

        var residentLibraries: [String] = []
        while true {
            let nameLongs = Int(try readLong("resident library name length"))
            if nameLongs == 0 { break }
            let byteLen = nameLongs * 4
            guard cursor + byteLen <= data.count else {
                throw TargetLoaderError.corruptedData("Truncated resident library name.")
            }
            let slice = data.subdata(in: cursor..<(cursor + byteLen))
            let trimmed = slice.prefix { $0 != 0 }
            residentLibraries.append(String(bytes: trimmed, encoding: .isoLatin1) ?? "")
            cursor += byteLen
        }

        let _ = try readLong("table size")
        let firstHunk = Int(try readLong("first hunk"))
        let lastHunk = Int(try readLong("last hunk"))
        guard lastHunk >= firstHunk, (lastHunk - firstHunk) < 1024 else {
            throw TargetLoaderError.corruptedData("Invalid hunk range \(firstHunk)...\(lastHunk).")
        }
        let segmentCount = (lastHunk - firstHunk) + 1

        var declaredSizes: [Int] = []
        var memoryFlags: [UInt32] = []
        declaredSizes.reserveCapacity(segmentCount)
        memoryFlags.reserveCapacity(segmentCount)

        for i in 0..<segmentCount {
            let raw = try readLong("hunk size \(i)")
            memoryFlags.append(raw & 0xC000_0000)
            declaredSizes.append(Int(raw & 0x3FFF_FFFF) * 4)
        }

        var segNames = [String?](repeating: nil, count: segmentCount)
        var segKinds = [MemorySegmentKind](repeating: .raw, count: segmentCount)
        var segPayloads = [Data](repeating: Data(), count: segmentCount)
        var segFileOffsets = [Int](repeating: 0, count: segmentCount)
        var segBSSSizes = [Int](repeating: 0, count: segmentCount)
        var relocations: [HunkRelocation] = []
        var symbols: [HunkSymbol] = []

        var currentHunk = 0
        var seenSegmentPayload = false

        while cursor < data.count && currentHunk < segmentCount {
            let rawType = try readLong("hunk type")
            let type = rawType & 0x3FFF_FFFF

            switch type {
            case hunkName:
                let nameLongs = Int(try readLong("hunk name length"))
                let byteLen = nameLongs * 4
                guard cursor + byteLen <= data.count else {
                    throw TargetLoaderError.corruptedData("Truncated HUNK_NAME.")
                }
                let slice = data.subdata(in: cursor..<(cursor + byteLen))
                segNames[currentHunk] = String(bytes: slice.prefix { $0 != 0 }, encoding: .isoLatin1)
                cursor += byteLen

            case hunkCode, hunkData:
                let longs = Int(try readLong("segment length"))
                let byteLen = longs * 4
                guard cursor + byteLen <= data.count else {
                    throw TargetLoaderError.corruptedData("Truncated segment payload in hunk \(currentHunk).")
                }
                segKinds[currentHunk] = (type == hunkCode) ? .code : .data
                segFileOffsets[currentHunk] = cursor
                segPayloads[currentHunk] = data.subdata(in: cursor..<(cursor + byteLen))
                if declaredSizes[currentHunk] > byteLen {
                    segBSSSizes[currentHunk] = declaredSizes[currentHunk] - byteLen
                }
                cursor += byteLen
                seenSegmentPayload = true

            case hunkBSS:
                let longs = Int(try readLong("BSS length"))
                let byteLen = longs * 4
                segKinds[currentHunk] = .bss
                segFileOffsets[currentHunk] = cursor
                segPayloads[currentHunk] = Data()
                segBSSSizes[currentHunk] = max(declaredSizes[currentHunk], byteLen)
                seenSegmentPayload = true

            case hunkReloc32:
                while true {
                    let count = Int(try readLong("reloc32 count"))
                    if count == 0 { break }
                    let target = Int(try readLong("reloc32 target"))
                    for _ in 0..<count {
                        let offset = Int(try readLong("reloc32 offset"))
                        relocations.append(HunkRelocation(
                            sourceSegment: currentHunk,
                            targetSegment: target,
                            offset: offset
                        ))
                    }
                }

            case hunkReloc32Short:
                while true {
                    let count = Int(try readShort("reloc32short count"))
                    if count == 0 { break }
                    let target = Int(try readShort("reloc32short target"))
                    for _ in 0..<count {
                        let offset = Int(try readShort("reloc32short offset"))
                        relocations.append(HunkRelocation(
                            sourceSegment: currentHunk,
                            targetSegment: target,
                            offset: offset
                        ))
                    }
                }
                if (cursor & 3) != 0 {
                    cursor += 4 - (cursor & 3)
                }

            case hunkSymbol:
                while true {
                    let nameLongs = Int(try readLong("symbol name length"))
                    if nameLongs == 0 { break }
                    let byteLen = nameLongs * 4
                    guard cursor + byteLen <= data.count else {
                        throw TargetLoaderError.corruptedData("Truncated HUNK_SYMBOL name.")
                    }
                    let slice = data.subdata(in: cursor..<(cursor + byteLen))
                    let name = String(bytes: slice.prefix { $0 != 0 }, encoding: .isoLatin1) ?? ""
                    cursor += byteLen
                    let offset = try readLong("symbol offset")
                    symbols.append(HunkSymbol(segment: currentHunk, name: name, offset: offset))
                }

            case hunkDebug:
                let longs = Int(try readLong("debug length"))
                let byteLen = longs * 4
                guard cursor + byteLen <= data.count else {
                    throw TargetLoaderError.corruptedData("Truncated HUNK_DEBUG block.")
                }
                cursor += byteLen

            case hunkEnd:
                if seenSegmentPayload {
                    currentHunk += 1
                    seenSegmentPayload = false
                }

            default:
                throw TargetLoaderError.unsupportedFormat(
                    String(format: "Unsupported hunk type $%08X in hunk %d.", type, currentHunk)
                )
            }
        }

        // Compute sequential relocated segment addresses (4-byte aligned)
        var segAddresses = [UInt32](repeating: 0, count: segmentCount)
        var nextAddr = baseAddress
        for i in 0..<segmentCount {
            segAddresses[i] = nextAddr
            let span = UInt32(max(4, (segPayloads[i].count + segBSSSizes[i] + 3) & ~3))
            nextAddr = nextAddr &+ span
        }

        // Apply RELOC32 onto in-memory segment copies
        for reloc in relocations {
            guard reloc.sourceSegment >= 0, reloc.sourceSegment < segmentCount,
                  reloc.targetSegment >= 0, reloc.targetSegment < segmentCount else {
                throw TargetLoaderError.corruptedData("Relocation references out-of-range segment.")
            }
            let off = reloc.offset
            guard off >= 0, off + 4 <= segPayloads[reloc.sourceSegment].count else {
                throw TargetLoaderError.corruptedData("Relocation offset \(off) out of bounds.")
            }
            var segData = segPayloads[reloc.sourceSegment]
            let s = segData.startIndex + off
            let original = (UInt32(segData[s]) << 24)
                | (UInt32(segData[s + 1]) << 16)
                | (UInt32(segData[s + 2]) << 8)
                | UInt32(segData[s + 3])
            let patched = original &+ segAddresses[reloc.targetSegment]
            segData[s] = UInt8((patched >> 24) & 0xFF)
            segData[s + 1] = UInt8((patched >> 16) & 0xFF)
            segData[s + 2] = UInt8((patched >> 8) & 0xFF)
            segData[s + 3] = UInt8(patched & 0xFF)
            segPayloads[reloc.sourceSegment] = segData
        }

        var memSegments: [MemorySegment] = []
        var hunkSegInfos: [HunkSegmentInfo] = []
        var signatures: [EmbeddedSignature] = []
        memSegments.reserveCapacity(segmentCount)
        hunkSegInfos.reserveCapacity(segmentCount)

        for i in 0..<segmentCount {
            let label = segNames[i] ?? "\(segKinds[i].rawValue.capitalized) \(i)"
            memSegments.append(MemorySegment(
                id: "hunk-\(i)",
                name: label,
                kind: segKinds[i],
                baseAddress: segAddresses[i],
                fileOffset: segFileOffsets[i],
                data: segPayloads[i],
                bssSize: segBSSSizes[i],
                memoryFlags: memoryFlags[i]
            ))
            hunkSegInfos.append(HunkSegmentInfo(
                index: i,
                name: segNames[i],
                kind: segKinds[i],
                declaredSize: declaredSizes[i],
                payloadFileOffset: segFileOffsets[i],
                payloadSize: segPayloads[i].count,
                bssSize: segBSSSizes[i],
                memoryFlags: memoryFlags[i],
                baseAddress: segAddresses[i]
            ))
            if !segPayloads[i].isEmpty {
                signatures.append(contentsOf: SignatureScanner.scan(segPayloads[i], baseAddress: segAddresses[i]))
            }
        }

        var entryPoints: [UInt32] = []
        if let firstCode = memSegments.first(where: { $0.kind == .code }) {
            entryPoints.append(firstCode.baseAddress)
        } else if let first = memSegments.first {
            entryPoints.append(first.baseAddress)
        }

        let inventory = HunkInventory(
            residentLibraries: residentLibraries,
            firstHunk: firstHunk,
            lastHunk: lastHunk,
            segments: hunkSegInfos,
            relocations: relocations,
            symbols: symbols
        )

        return TargetImage(
            sourceURL: sourceURL,
            fileName: fileName,
            kind: .hunk,
            rawBytes: data,
            baseAddress: baseAddress,
            defaultEntryPoints: entryPoints,
            segments: memSegments,
            signatures: signatures,
            hunkInfo: inventory
        )
    }
}
