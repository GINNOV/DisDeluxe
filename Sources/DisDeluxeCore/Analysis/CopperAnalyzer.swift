import Foundation

public struct CopperInstructionRow: Identifiable, Hashable, Codable, Sendable {
    public let address: UInt32
    public let word1: UInt16
    public let word2: UInt16
    public let mnemonic: String
    public let registerName: String?
    public let detail: String
    public let colorIndex: Int?
    public let colorRGB12: UInt16?

    public var id: UInt32 { address }
}

public struct CopperPaletteEntry: Identifiable, Hashable, Codable, Sendable {
    public let index: Int
    public let rgb12: UInt16
    public let address: UInt32

    public var id: String { "\(index)-\(address)" }
}

public struct CopperBitplanePointer: Identifiable, Hashable, Codable, Sendable {
    public let plane: Int
    public let highWord: UInt16?
    public let lowWord: UInt16?
    public let combinedAddress: UInt32?

    public var id: Int { plane }
}

public struct CopperListReport: Identifiable, Hashable, Codable, Sendable {
    public let startAddress: UInt32
    public let endAddress: UInt32
    public let sourceLabel: String
    public let instructions: [CopperInstructionRow]
    public let palette: [CopperPaletteEntry]
    public let bitplanes: [CopperBitplanePointer]
    public let bplcon0: UInt16?
    public let bitplaneDepth: Int?
    public let isHires: Bool
    public let isInterlaced: Bool
    public let isHAM: Bool
    public let diwstrt: UInt16?
    public let diwstop: UInt16?
    public let ddfstrt: UInt16?
    public let ddfstop: UInt16?
    public let moveCount: Int
    public let waitCount: Int
    public let terminatedByEnd: Bool

    public var id: UInt32 { startAddress }
}

public enum CopperAnalyzer {
    public static func analyze(
        at startAddress: UInt32,
        in image: TargetImage,
        label: String? = nil,
        maxInstructions: Int = 512
    ) -> CopperListReport? {
        guard (startAddress & 1) == 0, image.containsAddress(startAddress) else {
            return nil
        }

        var rows: [CopperInstructionRow] = []
        var paletteByIndex: [Int: CopperPaletteEntry] = [:]
        var bplHigh: [Int: UInt16] = [:]
        var bplLow: [Int: UInt16] = [:]
        var bplcon0: UInt16?
        var diwstrt: UInt16?
        var diwstop: UInt16?
        var ddfstrt: UInt16?
        var ddfstop: UInt16?
        var moveCount = 0
        var waitCount = 0
        var terminatedByEnd = false

        var addr = startAddress
        while rows.count < maxInstructions,
              let w1 = image.readUInt16(atAddress: addr),
              let w2 = image.readUInt16(atAddress: addr &+ 2) {
            let decoded = FlowAnalyzer.decodeCopperInstruction(word1: w1, word2: w2)
            var regName: String?
            var colorIdx: Int?

            if decoded.mnemonic == "MOVE" {
                moveCount += 1
                let regOffset = w1 & 0x01FE
                regName = HardwareSymbols.customRegisterName(for: regOffset) ?? String(format: "$dff%03x", regOffset)
                switch regOffset {
                case 0x08E: diwstrt = w2
                case 0x090: diwstop = w2
                case 0x092: ddfstrt = w2
                case 0x094: ddfstop = w2
                case 0x100: bplcon0 = w2
                case 0x0E0...0x0F6:
                    let rel = Int(regOffset - 0x0E0)
                    let plane = (rel / 4) + 1
                    if (rel % 4) == 0 {
                        bplHigh[plane] = w2
                    } else {
                        bplLow[plane] = w2
                    }
                case 0x180...0x1BE:
                    let idx = Int((regOffset - 0x180) / 2)
                    colorIdx = idx
                    paletteByIndex[idx] = CopperPaletteEntry(index: idx, rgb12: w2 & 0x0FFF, address: addr)
                default:
                    break
                }
            } else if decoded.mnemonic == "WAIT" || decoded.mnemonic == "SKIP" {
                waitCount += 1
            } else if decoded.mnemonic == "END" {
                terminatedByEnd = true
            }

            rows.append(CopperInstructionRow(
                address: addr,
                word1: w1,
                word2: w2,
                mnemonic: decoded.mnemonic,
                registerName: regName,
                detail: decoded.detail,
                colorIndex: colorIdx,
                colorRGB12: decoded.colorRGB12
            ))
            addr = addr &+ 4
            if terminatedByEnd { break }
        }

        guard !rows.isEmpty else { return nil }

        let planes = (1...6).compactMap { p -> CopperBitplanePointer? in
            let hi = bplHigh[p]
            let lo = bplLow[p]
            guard hi != nil || lo != nil else { return nil }
            let combined: UInt32? = (hi != nil && lo != nil) ? ((UInt32(hi!) << 16) | UInt32(lo!)) : nil
            return CopperBitplanePointer(plane: p, highWord: hi, lowWord: lo, combinedAddress: combined)
        }

        var depth: Int?
        var hires = false
        var lace = false
        var ham = false
        if let c0 = bplcon0 {
            let bpu = Int((c0 >> 12) & 0x7)
            let shresBit = ((c0 >> 4) & 1) != 0
            depth = (shresBit && bpu == 0) ? 8 : bpu
            hires = ((c0 >> 15) & 1) != 0
            lace = ((c0 >> 2) & 1) != 0
            ham = ((c0 >> 11) & 1) != 0
        }

        let palette = paletteByIndex.values.sorted { $0.index < $1.index }
        return CopperListReport(
            startAddress: startAddress,
            endAddress: addr,
            sourceLabel: label ?? String(format: "Copper @ $%06X", startAddress),
            instructions: rows,
            palette: palette,
            bitplanes: planes,
            bplcon0: bplcon0,
            bitplaneDepth: depth,
            isHires: hires,
            isInterlaced: lace,
            isHAM: ham,
            diwstrt: diwstrt,
            diwstop: diwstop,
            ddfstrt: ddfstrt,
            ddfstop: ddfstop,
            moveCount: moveCount,
            waitCount: waitCount,
            terminatedByEnd: terminatedByEnd
        )
    }

    public static func analyzeAll(
        image: TargetImage,
        project: DisDeluxeProject,
        listing: DisassemblyListing
    ) -> [CopperListReport] {
        var seen = Set<UInt32>()
        var reports: [CopperListReport] = []

        for region in project.regions where region.kind == .copperList {
            guard seen.insert(region.start).inserted else { continue }
            let count = max(1, region.length / 4)
            let label = project.labels[region.start] ?? String(format: "Copper region $%06X", region.start)
            if let rep = analyze(at: region.start, in: image, label: label, maxInstructions: min(512, count)) {
                reports.append(rep)
            }
        }

        for addr in listing.discoveredCopperAddresses {
            guard seen.insert(addr).inserted else { continue }
            let label = project.labels[addr] ?? String(format: "COPxLC @ $%06X", addr)
            if let rep = analyze(at: addr, in: image, label: label, maxInstructions: 256) {
                reports.append(rep)
            }
        }

        return reports.sorted { $0.startAddress < $1.startAddress }
    }
}
