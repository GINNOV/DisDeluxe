import Foundation

public enum AnchorCategory: String, Codable, Sendable, CaseIterable, Hashable {
    case palNtsc = "PAL / NTSC Detection"
    case beamRng = "Beam Wait / RNG"
    case audio = "Audio / Paula"
    case copper = "Copper Setup"
    case collision = "Collision"
    case input = "Input"
    case irqDma = "IRQ / DMA / VBlank"
    case blitter = "Blitter"
    case disk = "Disk / Trackloader"
    case osLvo = "OS / LVO Call"

    public var sortOrder: Int {
        switch self {
        case .palNtsc: 0
        case .beamRng: 1
        case .copper: 2
        case .audio: 3
        case .collision: 4
        case .input: 5
        case .irqDma: 6
        case .blitter: 7
        case .disk: 8
        case .osLvo: 9
        }
    }
}

public struct SemanticAnchor: Identifiable, Hashable, Codable, Sendable {
    public let address: UInt32
    public let subroutineAddress: UInt32?
    public let category: AnchorCategory
    public let registerName: String
    public let detail: String
    public let instructionText: String

    public var id: String { "\(address)-\(category.rawValue)-\(registerName)" }

    public init(
        address: UInt32,
        subroutineAddress: UInt32?,
        category: AnchorCategory,
        registerName: String,
        detail: String,
        instructionText: String
    ) {
        self.address = address
        self.subroutineAddress = subroutineAddress
        self.category = category
        self.registerName = registerName
        self.detail = detail
        self.instructionText = instructionText
    }
}

public enum SemanticAnchorScanner {
    public static func scan(
        image: TargetImage,
        project: DisDeluxeProject,
        listing: DisassemblyListing
    ) -> [SemanticAnchor] {
        var anchors: [SemanticAnchor] = []
        var seen = Set<String>()

        func containingSubroutine(for address: UInt32) -> UInt32? {
            for sub in listing.subroutines {
                if address >= sub.address && address < sub.endAddress {
                    return sub.address
                }
            }
            return nil
        }

        let formatOptions = M68kFormatOptions(
            resolveSymbol: { listing.resolvedLabel(at: $0, project: project) },
            resolveBranchLabel: { listing.resolvedLabel(at: $0, project: project) },
            resolveHardwareName: { HardwareSymbols.name(forAddress: $0) },
            emitRawWordsForNonCanonical: true
        )

        for (addr, inst) in listing.instructions {
            let subAddr = containingSubroutine(for: addr)
            let text = M68kFormatter.formatLine(inst, options: formatOptions)
            let hwAddrs = listing.allHardwareAddresses(at: addr)

            for hw in hwAddrs {
                guard let category = anchorCategory(forHardwareAddress: hw),
                      let regName = HardwareSymbols.name(forAddress: hw) else {
                    continue
                }
                let detail = HardwareSymbols.description(forAddress: hw) ?? BinaryRead.formatHex(hw)
                let key = "\(addr)-\(category.rawValue)-\(regName)"
                if seen.insert(key).inserted {
                    anchors.append(SemanticAnchor(
                        address: addr,
                        subroutineAddress: subAddr,
                        category: category,
                        registerName: regName,
                        detail: detail,
                        instructionText: text
                    ))
                }
            }

            if let lvo = inst.lvoOffset {
                let name = HardwareSymbols.lvoName(forOffset: lvo) ?? "LVO(\(lvo))"
                let detail = HardwareSymbols.lvoContextHint(forOffset: lvo)
                    ?? HardwareSymbols.lvoDescription(forOffset: lvo)
                    ?? "Library vector offset \(lvo)"
                let key = "\(addr)-lvo-\(lvo)"
                if seen.insert(key).inserted {
                    anchors.append(SemanticAnchor(
                        address: addr,
                        subroutineAddress: subAddr,
                        category: .osLvo,
                        registerName: name,
                        detail: detail,
                        instructionText: text
                    ))
                }
            }
        }

        // Surface MFM disk sync words found by SignatureScanner
        for sig in image.signatures where sig.kind == .syncWord4489 {
            let addr = sig.address ?? UInt32(sig.fileOffset)
            let key = "\(addr)-sync"
            if seen.insert(key).inserted {
                anchors.append(SemanticAnchor(
                    address: addr,
                    subroutineAddress: containingSubroutine(for: addr),
                    category: .disk,
                    registerName: "$44894489",
                    detail: sig.detail,
                    instructionText: "dc.l $44894489"
                ))
            }
        }

        anchors.sort {
            if $0.category.sortOrder != $1.category.sortOrder {
                return $0.category.sortOrder < $1.category.sortOrder
            }
            return $0.address < $1.address
        }
        return anchors
    }

    private static func anchorCategory(forHardwareAddress address: UInt32) -> AnchorCategory? {
        let masked = address & 0x00FF_FFFF
        if masked >= 0x00DF_F000 && masked <= 0x00DF_F1FF {
            let off = (masked - 0x00DF_F000) & ~1
            switch off {
            case 0x004, 0x1DC: return .palNtsc
            case 0x006: return .beamRng
            case 0x0A0...0x0DF: return .audio
            case 0x02E, 0x080...0x08A: return .copper
            case 0x00E, 0x098: return .collision
            case 0x00A, 0x00C, 0x012, 0x014, 0x016, 0x034: return .input
            case 0x01C, 0x01E, 0x096, 0x09A, 0x09C: return .irqDma
            case 0x000, 0x002, 0x040...0x076: return .blitter
            case 0x01A, 0x020...0x026, 0x07E, 0x09E: return .disk
            default: return nil
            }
        }
        switch masked {
        case 0x00BF_E001: return .input
        case 0x00BF_D000, 0x00BF_D100: return .disk
        default: return nil
        }
    }
}
