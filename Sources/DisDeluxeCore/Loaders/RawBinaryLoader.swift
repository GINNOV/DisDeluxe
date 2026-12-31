import Foundation

public enum SignatureScanner {
    private static let knownIFFTypes: Set<String> = [
        "ILBM", "PBM ", "8SVX", "ANIM", "SMUS", "FTXT", "AIFF", "ACBM", "PREF"
    ]

    private static let knownPackers: [(bytes: [UInt8], name: String)] = [
        (Array("PP20".utf8), "PowerPacker 2.0"),
        ([0x52, 0x4E, 0x43, 0x01], "Rob Northen RNC1"),
        ([0x52, 0x4E, 0x43, 0x02], "Rob Northen RNC2"),
        (Array("IMP!".utf8), "Imploder"),
        (Array("ATN!".utf8), "Imploder (ATN!)"),
        (Array("CrM!".utf8), "Crunch-Mania"),
        (Array("CrM2".utf8), "Crunch-Mania 2"),
        (Array("TPWM".utf8), "TurboPacker")
    ]

    public static func scan(
        _ data: Data,
        baseAddress: UInt32? = nil,
        maxResults: Int = 256
    ) -> [EmbeddedSignature] {
        guard data.count >= 8 else { return [] }
        let bytes = [UInt8](data)
        var results: [EmbeddedSignature] = []
        results.reserveCapacity(16)

        var lastSyncOffset = -1024
        var i = 0
        let count = bytes.count

        while i + 4 <= count {
            if results.count >= maxResults { break }
            let b0 = bytes[i]
            let b1 = bytes[i + 1]
            let b2 = bytes[i + 2]
            let b3 = bytes[i + 3]

            // IFF FORM header
            if b0 == 0x46 && b1 == 0x4F && b2 == 0x52 && b3 == 0x4D, i + 12 <= count {
                let formSize = (UInt32(bytes[i + 4]) << 24)
                    | (UInt32(bytes[i + 5]) << 16)
                    | (UInt32(bytes[i + 6]) << 8)
                    | UInt32(bytes[i + 7])
                if formSize >= 12 && formSize <= UInt32(count - i) + 64,
                   let formID = String(bytes: bytes[(i + 8)..<(i + 12)], encoding: .ascii),
                   knownIFFTypes.contains(formID) {
                    let addr = baseAddress.map { $0 &+ UInt32(i) }
                    results.append(EmbeddedSignature(
                        kind: .iffForm(formID),
                        fileOffset: i,
                        address: addr,
                        detail: "\(formID.trimmingCharacters(in: .whitespaces)) (\(formSize + 8) bytes)"
                    ))
                    i += 4
                    continue
                }
            }

            // Embedded AmigaDOS HUNK_HEADER (00 00 03 F3)
            if (i & 1) == 0 && b0 == 0x00 && b1 == 0x00 && b2 == 0x03 && b3 == 0xF3, i + 24 <= count {
                let resLibCount = readU32(bytes, at: i + 4)
                let tableSize = readU32(bytes, at: i + 8)
                let firstHunk = readU32(bytes, at: i + 12)
                let lastHunk = readU32(bytes, at: i + 16)
                if resLibCount == 0 && tableSize >= 1 && tableSize <= 64 && firstHunk <= lastHunk && (lastHunk - firstHunk) < 64 {
                    let hunkCount = Int(lastHunk - firstHunk + 1)
                    let headerEnd = i + 20 + hunkCount * 4
                    if headerEnd + 4 <= count {
                        let firstPayloadType = readU32(bytes, at: headerEnd) & 0x3FFF_FFFF
                        if firstPayloadType == 0x3E8 || firstPayloadType == 0x3E9 || firstPayloadType == 0x3EA || firstPayloadType == 0x3EB {
                            let addr = baseAddress.map { $0 &+ UInt32(i) }
                            results.append(EmbeddedSignature(
                                kind: .amigaHunk,
                                fileOffset: i,
                                address: addr,
                                detail: "\(hunkCount) hunk\(hunkCount == 1 ? "" : "s")"
                            ))
                            i += 4
                            continue
                        }
                    }
                }
            }

            // Disk sync words ($4489 $4489)
            if b0 == 0x44 && b1 == 0x89 && b2 == 0x44 && b3 == 0x89 && (i - lastSyncOffset) >= 512 {
                lastSyncOffset = i
                let addr = baseAddress.map { $0 &+ UInt32(i) }
                results.append(EmbeddedSignature(
                    kind: .syncWord4489,
                    fileOffset: i,
                    address: addr,
                    detail: "MFM sync $44894489"
                ))
                i += 4
                continue
            }

            // Packer magic
            if b0 == 0x50 || b0 == 0x52 || b0 == 0x49 || b0 == 0x41 || b0 == 0x43 || b0 == 0x54 {
                for packer in knownPackers {
                    let pb = packer.bytes
                    if b0 == pb[0] && b1 == pb[1] && b2 == pb[2] && b3 == pb[3] {
                        // Avoid noisy false positives inside ASCII strings for 4-byte magics
                        let isValidContext: Bool
                        if packer.name.hasPrefix("Rob Northen") && i + 12 <= count {
                            let unpacked = readU32(bytes, at: i + 4)
                            let packed = readU32(bytes, at: i + 8)
                            isValidContext = unpacked > 0 && unpacked < 4_000_000 && packed > 0 && packed < 2_000_000
                        } else if packer.name == "PowerPacker 2.0" {
                            isValidContext = (i & 1) == 0 && i + 12 <= count
                        } else {
                            isValidContext = (i & 1) == 0 && i + 16 <= count
                        }
                        if isValidContext {
                            let addr = baseAddress.map { $0 &+ UInt32(i) }
                            results.append(EmbeddedSignature(
                                kind: .packer(packer.name),
                                fileOffset: i,
                                address: addr,
                                detail: packer.name
                            ))
                            break
                        }
                    }
                }
            }

            i += 1
        }

        return results
    }

    @inline(__always)
    private static func readU32(_ bytes: [UInt8], at i: Int) -> UInt32 {
        (UInt32(bytes[i]) << 24)
            | (UInt32(bytes[i + 1]) << 16)
            | (UInt32(bytes[i + 2]) << 8)
            | UInt32(bytes[i + 3])
    }
}

public enum RawBinaryLoader {
    public static func load(
        data: Data,
        fileName: String,
        sourceURL: URL? = nil,
        baseAddress: UInt32 = 0x0003_0000,
        entryPoints: [UInt32]? = nil
    ) -> TargetImage {
        let entries = (entryPoints?.isEmpty == false) ? entryPoints! : [baseAddress]
        let segment = MemorySegment(
            id: "seg-0",
            name: fileName,
            kind: .raw,
            baseAddress: baseAddress,
            fileOffset: 0,
            data: data
        )
        let signatures = SignatureScanner.scan(data, baseAddress: baseAddress)
        return TargetImage(
            sourceURL: sourceURL,
            fileName: fileName,
            kind: .raw,
            rawBytes: data,
            baseAddress: baseAddress,
            defaultEntryPoints: entries,
            segments: [segment],
            signatures: signatures
        )
    }
}
