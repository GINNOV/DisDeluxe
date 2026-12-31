import Foundation

public struct BPStateSnapshot: Sendable, Hashable, Codable {
    public let dataRegisters: [UInt32]    // d0..d7
    public let addressRegisters: [UInt32] // a0..a7
    public let sr: UInt16
    public let pc: UInt32
    public let otherStackPointer: UInt32?
    public let customRegisters: [UInt16]  // 256 words for $DFF000..$DFF1FE
    public let chipRAMSize: Int
    public let extraStateLines: [String]

    public func customRegister(offset: Int) -> UInt16? {
        let idx = offset / 2
        guard offset >= 0, (offset & 1) == 0, idx < customRegisters.count else { return nil }
        return customRegisters[idx]
    }
}

public enum BPStateLoader {
    public static func load(directoryURL: URL) throws -> TargetImage {
        let chipURL = directoryURL.appendingPathComponent("chip.bin")
        let cregURL = directoryURL.appendingPathComponent("creg.bin")
        let stateURL = directoryURL.appendingPathComponent("state.txt")

        guard FileManager.default.fileExists(atPath: chipURL.path) else {
            throw TargetLoaderError.missingFile("Missing chip.bin in \(directoryURL.path)")
        }
        let chipData = try Data(contentsOf: chipURL)

        var customRegs: [UInt16] = []
        if FileManager.default.fileExists(atPath: cregURL.path) {
            let cregData = try Data(contentsOf: cregURL)
            customRegs.reserveCapacity(cregData.count / 2)
            var off = 0
            while off + 2 <= cregData.count {
                customRegs.append(BinaryRead.u16BE(cregData, at: off) ?? 0)
                off += 2
            }
        }

        var dRegs = [UInt32](repeating: 0, count: 8)
        var aRegs = [UInt32](repeating: 0, count: 8)
        var sr: UInt16 = 0
        var pc: UInt32 = 0
        var otherSP: UInt32?
        var extraLines: [String] = []

        if FileManager.default.fileExists(atPath: stateURL.path) {
            let text = try String(contentsOf: stateURL, encoding: .utf8)
            let lines = text.split(whereSeparator: \.isNewline).map {
                String($0).trimmingCharacters(in: .whitespaces)
            }.filter { !$0.isEmpty }

            if lines.count >= 1 {
                let vals = parseHexLine(lines[0])
                for i in 0..<min(8, vals.count) { dRegs[i] = vals[i] }
            }
            if lines.count >= 2 {
                let vals = parseHexLine(lines[1])
                for i in 0..<min(8, vals.count) { aRegs[i] = vals[i] }
            }
            if lines.count >= 3 {
                let vals = parseHexLine(lines[2])
                if let first = vals.first { sr = UInt16(first & 0xFFFF) }
                if vals.count >= 4 {
                    pc = vals[3]
                } else if vals.count >= 2 {
                    pc = vals.last ?? 0
                }
            }
            if lines.count > 3 {
                for line in lines.dropFirst(3) {
                    if line.hasPrefix("@sp") {
                        let parts = line.split(whereSeparator: \.isWhitespace)
                        if parts.count >= 2, let sp = UInt32(parts[1], radix: 16) {
                            otherSP = sp
                        }
                    } else {
                        extraLines.append(line)
                    }
                }
            }
        }

        let snapshot = BPStateSnapshot(
            dataRegisters: dRegs,
            addressRegisters: aRegs,
            sr: sr,
            pc: pc,
            otherStackPointer: otherSP,
            customRegisters: customRegs,
            chipRAMSize: chipData.count,
            extraStateLines: extraLines
        )

        let seg = MemorySegment(
            id: "chip-ram",
            name: "Chip RAM",
            kind: .chipRAM,
            baseAddress: 0,
            fileOffset: 0,
            data: chipData
        )
        let signatures = SignatureScanner.scan(chipData, baseAddress: 0)
        let entries = pc > 0 && Int(pc) < chipData.count ? [pc] : []

        return TargetImage(
            sourceURL: directoryURL,
            fileName: directoryURL.lastPathComponent,
            kind: .bpstate,
            rawBytes: chipData,
            baseAddress: 0,
            defaultEntryPoints: entries,
            segments: [seg],
            signatures: signatures,
            bpState: snapshot
        )
    }

    private static func parseHexLine(_ line: String) -> [UInt32] {
        line.split(whereSeparator: \.isWhitespace).compactMap { UInt32($0, radix: 16) }
    }
}
