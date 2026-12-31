import CryptoKit
import Foundation

public enum ADFFilesystemKind: String, Codable, Sendable {
    case ofs
    case ffs
    case ndos

    public var displayName: String {
        switch self {
        case .ofs: "AmigaDOS OFS"
        case .ffs: "AmigaDOS FFS"
        case .ndos: "NDOS / Custom Trackloader"
        }
    }
}

public struct ADFBootblockInfo: Hashable, Codable, Sendable {
    public let magicBytes: Data
    public let magicString: String
    public let dosFlags: UInt8?
    public let storedChecksum: UInt32
    public let computedChecksum: UInt32
    public let isChecksumValid: Bool
    public let hasBootCode: Bool
    public let rootBlockPointer: UInt32
}

public struct ADFFileEntry: Identifiable, Hashable, Codable, Sendable {
    public let path: String
    public let name: String
    public let isDirectory: Bool
    public let headerSector: Int
    public let byteSize: Int

    public var id: String { "\(headerSector)-\(path)" }
}

public struct TrackEntropy: Identifiable, Hashable, Codable, Sendable {
    public let track: Int
    public let fileOffset: Int
    public let byteCount: Int
    public let entropy: Double
    public let isBlank: Bool
    public let isFiller: Bool
    public let sha256Prefix: String

    public var id: Int { track }
}

public struct MirroredTrackRun: Identifiable, Hashable, Codable, Sendable {
    public let firstStartTrack: Int
    public let secondStartTrack: Int
    public let trackCount: Int
    public let exactMatchCount: Int

    public var id: String { "\(firstStartTrack)-\(secondStartTrack)-\(trackCount)" }
    public var description: String {
        "Tracks \(firstStartTrack)–\(firstStartTrack + trackCount - 1) mirror \(secondStartTrack)–\(secondStartTrack + trackCount - 1) (\(exactMatchCount)/\(trackCount) exact)"
    }
}

public struct ADFInventory: Sendable, Hashable, Codable {
    public let isHighDensity: Bool
    public let trackCount: Int
    public let sectorsPerTrack: Int
    public let sectorSize: Int
    public let filesystemKind: ADFFilesystemKind
    public let bootblock: ADFBootblockInfo
    public let volumeName: String?
    public let isValidRootBlock: Bool
    public let files: [ADFFileEntry]
    public let trackEntropy: [TrackEntropy]
    public let mirroredRuns: [MirroredTrackRun]
}

public enum ADFLoader {
    public static let sectorSize = 512
    public static let trackCount = 160
    public static let ddSectorsPerTrack = 11
    public static let hdSectorsPerTrack = 22
    public static let ddSize = trackCount * ddSectorsPerTrack * sectorSize // 901,120
    public static let hdSize = trackCount * hdSectorsPerTrack * sectorSize // 1,802,240

    public static func load(data: Data, fileName: String, sourceURL: URL? = nil) throws -> TargetImage {
        guard data.count == ddSize || data.count == hdSize else {
            throw TargetLoaderError.unsupportedFormat(
                "Unsupported ADF size (\(data.count) bytes). Expected \(ddSize) (DD) or \(hdSize) (HD)."
            )
        }

        let isHD = data.count == hdSize
        let sectorsPerTrack = isHD ? hdSectorsPerTrack : ddSectorsPerTrack
        let totalSectors = trackCount * sectorsPerTrack
        let rootSector = totalSectors / 2

        let boot = parseBootblock(data)
        var fsKind: ADFFilesystemKind = .ndos
        var volumeName: String?
        var files: [ADFFileEntry] = []
        var isValidRoot = false

        if let flags = boot.dosFlags {
            let isFFS = (flags & 0x01) != 0
            if let root = parseRootBlock(data, sector: rootSector) {
                isValidRoot = true
                volumeName = root.volumeName
                fsKind = isFFS ? .ffs : .ofs
                files = walkDirectory(data: data, hashTable: root.hashTable, prefix: "", totalSectors: totalSectors)
            } else {
                fsKind = .ndos
            }
        }

        let bytesPerTrack = sectorsPerTrack * sectorSize
        var entropies: [TrackEntropy] = []
        entropies.reserveCapacity(trackCount)
        for track in 0..<trackCount {
            let off = track * bytesPerTrack
            let trackData = data.subdata(in: off..<(off + bytesPerTrack))
            let entropy = BinaryRead.shannonEntropy(trackData)
            let isBlank = trackData.allSatisfy { $0 == 0 }
            let isFiller = !isBlank && isFormatFiller(trackData)
            let digest = SHA256.hash(data: trackData)
            let prefix = digest.prefix(4).map { String(format: "%02x", $0) }.joined()
            entropies.append(TrackEntropy(
                track: track,
                fileOffset: off,
                byteCount: bytesPerTrack,
                entropy: entropy,
                isBlank: isBlank,
                isFiller: isFiller,
                sha256Prefix: prefix
            ))
        }

        let mirroredRuns = detectMirroredRuns(entropies)
        let signatures = SignatureScanner.scan(data, baseAddress: 0)

        let inventory = ADFInventory(
            isHighDensity: isHD,
            trackCount: trackCount,
            sectorsPerTrack: sectorsPerTrack,
            sectorSize: sectorSize,
            filesystemKind: fsKind,
            bootblock: boot,
            volumeName: volumeName,
            isValidRootBlock: isValidRoot,
            files: files,
            trackEntropy: entropies,
            mirroredRuns: mirroredRuns
        )

        // Expose the bootblock as primary code segment starting at $0 (entry $0C when boot code exists)
        let bootSeg = MemorySegment(
            id: "bootblock",
            name: "Bootblock",
            kind: .code,
            baseAddress: 0,
            fileOffset: 0,
            data: data.subdata(in: 0..<min(1024, data.count))
        )
        let diskSeg = MemorySegment(
            id: "disk-body",
            name: "Disk Tracks",
            kind: .diskTrack,
            baseAddress: 0x400,
            fileOffset: 0x400,
            data: data.subdata(in: 0x400..<data.count)
        )
        let entries: [UInt32] = boot.hasBootCode ? [0x0C] : []

        return TargetImage(
            sourceURL: sourceURL,
            fileName: fileName,
            kind: .adf,
            rawBytes: data,
            baseAddress: 0,
            defaultEntryPoints: entries,
            segments: [bootSeg, diskSeg],
            signatures: signatures,
            adfInfo: inventory
        )
    }

    public static func computeBootblockChecksum(_ data: Data) -> UInt32 {
        guard data.count >= 1024 else { return 0 }
        var sum: UInt32 = 0
        for i in 0..<256 {
            if i == 1 { continue } // skip stored checksum at offset 4..7
            let word = BinaryRead.u32BE(data, at: i * 4) ?? 0
            let (partial, overflow) = sum.addingReportingOverflow(word)
            sum = overflow ? (partial &+ 1) : partial
        }
        return ~sum
    }

    public static func computeBlockChecksum(_ block: Data) -> UInt32 {
        guard block.count == sectorSize else { return 0 }
        var sum: UInt32 = 0
        for i in 0..<128 {
            if i == 5 { continue } // checksum field at offset 20
            let word = BinaryRead.u32BE(block, at: i * 4) ?? 0
            sum &+= word
        }
        return (~sum) &+ 1
    }

    public static func extractTrackSlice(
        adfData: Data,
        startTrack: Int,
        trackCount count: Int,
        loadAddress: UInt32 = 0x0003_0000,
        entryPoints: [UInt32]? = nil
    ) throws -> TargetImage {
        let isHD = adfData.count == hdSize
        let spt = isHD ? hdSectorsPerTrack : ddSectorsPerTrack
        let bytesPerTrack = spt * sectorSize
        guard startTrack >= 0, count > 0, (startTrack + count) * bytesPerTrack <= adfData.count else {
            throw TargetLoaderError.corruptedData("Track range \(startTrack)..<\(startTrack + count) out of bounds.")
        }
        let off = startTrack * bytesPerTrack
        let slice = adfData.subdata(in: off..<(off + count * bytesPerTrack))
        return RawBinaryLoader.load(
            data: slice,
            fileName: "tracks_\(startTrack)-\(startTrack + count - 1).bin",
            baseAddress: loadAddress,
            entryPoints: entryPoints
        )
    }

    public static func extractFile(adfData: Data, entry: ADFFileEntry, isFFS: Bool) throws -> Data {
        let totalSectors = adfData.count / sectorSize
        guard entry.headerSector >= 0, entry.headerSector < totalSectors else {
            throw TargetLoaderError.corruptedData("Invalid file header sector \(entry.headerSector).")
        }
        var output = Data()
        output.reserveCapacity(entry.byteSize)

        var currentHeaderSector = entry.headerSector
        var visited = Set<Int>()
        let maxDataBlocks = 72
        let payloadPerBlock = isFFS ? 512 : 488

        while currentHeaderSector > 0 && currentHeaderSector < totalSectors && visited.insert(currentHeaderSector).inserted {
            let block = adfData.subdata(in: (currentHeaderSector * sectorSize)..<((currentHeaderSector + 1) * sectorSize))
            let highSeq = Int(BinaryRead.u32BE(block, at: 8) ?? 0)
            let count = min(highSeq, maxDataBlocks)

            // Data block pointers are stored from offset 0x134 backwards down to 0x18
            for i in 0..<count {
                let ptrOffset = 0x134 - i * 4
                let dataSector = Int(BinaryRead.u32BE(block, at: ptrOffset) ?? 0)
                guard dataSector > 0 && dataSector < totalSectors else { continue }
                let dataBlock = adfData.subdata(in: (dataSector * sectorSize)..<((dataSector + 1) * sectorSize))
                if isFFS {
                    let take = min(payloadPerBlock, max(0, entry.byteSize - output.count))
                    output.append(dataBlock.prefix(take))
                } else {
                    let dataSize = Int(BinaryRead.u32BE(dataBlock, at: 12) ?? 0)
                    let take = min(min(dataSize, payloadPerBlock), max(0, entry.byteSize - output.count))
                    output.append(dataBlock.subdata(in: 24..<(24 + take)))
                }
                if output.count >= entry.byteSize {
                    return output
                }
            }

            currentHeaderSector = Int(BinaryRead.u32BE(block, at: 0x1F8) ?? 0)
        }

        return output
    }

    // MARK: - Helpers

    private static func parseBootblock(_ data: Data) -> ADFBootblockInfo {
        let magic = data.subdata(in: 0..<4)
        let isDOS = magic[0] == 0x44 && magic[1] == 0x4F && magic[2] == 0x53 && magic[3] <= 7
        let magicStr: String
        if isDOS {
            magicStr = "DOS\(magic[3])"
        } else {
            magicStr = magic.map { ($0 >= 0x20 && $0 <= 0x7E) ? String(UnicodeScalar($0)) : "." }.joined()
        }
        let stored = BinaryRead.u32BE(data, at: 4) ?? 0
        let computed = computeBootblockChecksum(data)
        let rootPtr = BinaryRead.u32BE(data, at: 8) ?? 0
        let hasBootCode = data[12..<1024].contains { $0 != 0 }

        return ADFBootblockInfo(
            magicBytes: magic,
            magicString: magicStr,
            dosFlags: isDOS ? magic[3] : nil,
            storedChecksum: stored,
            computedChecksum: computed,
            isChecksumValid: stored == computed,
            hasBootCode: hasBootCode,
            rootBlockPointer: rootPtr
        )
    }

    private struct RootBlockData {
        let volumeName: String
        let hashTable: [Int]
    }

    private static func parseRootBlock(_ data: Data, sector: Int) -> RootBlockData? {
        let off = sector * sectorSize
        guard off + sectorSize <= data.count else { return nil }
        let block = data.subdata(in: off..<(off + sectorSize))
        let type = BinaryRead.u32BE(block, at: 0) ?? 0
        let secType = Int32(bitPattern: BinaryRead.u32BE(block, at: sectorSize - 4) ?? 0)
        guard type == 2 && secType == 1 else { return nil }
        let storedChecksum = BinaryRead.u32BE(block, at: 20) ?? 0
        let computedChecksum = computeBlockChecksum(block)
        guard storedChecksum == computedChecksum else { return nil }

        let nameLen = Int(block[0x1B0])
        let safeLen = min(nameLen, 30)
        let name = String(bytes: block[0x1B1..<(0x1B1 + safeLen)], encoding: .isoLatin1) ?? ""

        var hashTable: [Int] = []
        hashTable.reserveCapacity(72)
        for i in 0..<72 {
            let entry = Int(BinaryRead.u32BE(block, at: 24 + i * 4) ?? 0)
            if entry != 0 { hashTable.append(entry) }
        }
        return RootBlockData(volumeName: name, hashTable: hashTable)
    }

    private static func walkDirectory(
        data: Data,
        hashTable: [Int],
        prefix: String,
        totalSectors: Int,
        visited: inout Set<Int>
    ) -> [ADFFileEntry] {
        var entries: [ADFFileEntry] = []
        for startSector in hashTable {
            var sector = startSector
            while sector > 0 && sector < totalSectors && visited.insert(sector).inserted {
                let off = sector * sectorSize
                let block = data.subdata(in: off..<(off + sectorSize))
                let type = BinaryRead.u32BE(block, at: 0) ?? 0
                let secType = Int32(bitPattern: BinaryRead.u32BE(block, at: sectorSize - 4) ?? 0)
                guard type == 2 else { break }

                let nameLen = min(Int(block[0x1B0]), 30)
                let name = String(bytes: block[0x1B1..<(0x1B1 + nameLen)], encoding: .isoLatin1) ?? "entry_\(sector)"
                let fullPath = prefix.isEmpty ? name : "\(prefix)/\(name)"

                if secType == 2 {
                    // User directory
                    entries.append(ADFFileEntry(
                        path: fullPath,
                        name: name,
                        isDirectory: true,
                        headerSector: sector,
                        byteSize: 0
                    ))
                    var childHash: [Int] = []
                    for i in 0..<72 {
                        let child = Int(BinaryRead.u32BE(block, at: 24 + i * 4) ?? 0)
                        if child != 0 { childHash.append(child) }
                    }
                    entries.append(contentsOf: walkDirectory(
                        data: data,
                        hashTable: childHash,
                        prefix: fullPath,
                        totalSectors: totalSectors,
                        visited: &visited
                    ))
                } else if secType == -3 {
                    // File header
                    let byteSize = Int(BinaryRead.u32BE(block, at: 0x144) ?? 0)
                    entries.append(ADFFileEntry(
                        path: fullPath,
                        name: name,
                        isDirectory: false,
                        headerSector: sector,
                        byteSize: byteSize
                    ))
                }

                // Follow hash chain
                sector = Int(BinaryRead.u32BE(block, at: 0x1F0) ?? 0)
            }
        }
        return entries.sorted { $0.path.localizedCaseInsensitiveCompare($1.path) == .orderedAscending }
    }

    private static func walkDirectory(data: Data, hashTable: [Int], prefix: String, totalSectors: Int) -> [ADFFileEntry] {
        var visited = Set<Int>()
        return walkDirectory(data: data, hashTable: hashTable, prefix: prefix, totalSectors: totalSectors, visited: &visited)
    }

    private static func isFormatFiller(_ trackData: Data) -> Bool {
        // Common Amiga format filler words: DOS\0, DoS\0, D_S\0, or repeated 4-byte pattern
        guard trackData.count >= 16 else { return false }
        let s = trackData.startIndex
        let w0 = trackData[s], w1 = trackData[s + 1], w2 = trackData[s + 2], w3 = trackData[s + 3]
        var matches = 0
        let sampleCount = min(64, trackData.count / 4)
        for i in 0..<sampleCount {
            let p = s + i * 4
            if trackData[p] == w0 && trackData[p + 1] == w1 && trackData[p + 2] == w2 && trackData[p + 3] == w3 {
                matches += 1
            }
        }
        return matches >= Int(Double(sampleCount) * 0.9)
    }

    private static func detectMirroredRuns(_ tracks: [TrackEntropy]) -> [MirroredTrackRun] {
        // Find runs of >= 6 non-blank, non-filler tracks whose entropy profile closely matches another track range
        let n = tracks.count
        var runs: [MirroredTrackRun] = []
        var used = Set<Int>()

        for i in 0..<n where !tracks[i].isBlank && !tracks[i].isFiller && !used.contains(i) {
            var bestLen = 0
            var bestJ = -1
            var bestExact = 0

            for j in (i + 6)..<n where !tracks[j].isBlank && !tracks[j].isFiller && !used.contains(j) {
                var len = 0
                var exact = 0
                while i + len < j && j + len < n {
                    let a = tracks[i + len]
                    let b = tracks[j + len]
                    if a.isBlank || a.isFiller || b.isBlank || b.isFiller { break }
                    if a.sha256Prefix == b.sha256Prefix {
                        exact += 1
                        len += 1
                    } else if abs(a.entropy - b.entropy) < 0.12 && a.entropy > 1.0 {
                        len += 1
                    } else {
                        break
                    }
                }
                if len >= 6 && (exact >= 2 || len >= 10) && len > bestLen {
                    bestLen = len
                    bestJ = j
                    bestExact = exact
                }
            }

            if bestLen >= 6 && bestJ >= 0 {
                runs.append(MirroredTrackRun(
                    firstStartTrack: i,
                    secondStartTrack: bestJ,
                    trackCount: bestLen,
                    exactMatchCount: bestExact
                ))
                for k in 0..<bestLen {
                    used.insert(i + k)
                    used.insert(bestJ + k)
                }
            }
        }
        return runs
    }
}
