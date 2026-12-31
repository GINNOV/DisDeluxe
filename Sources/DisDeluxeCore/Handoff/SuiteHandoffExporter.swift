import Foundation

public struct RipDeluxeSliceManifest: Codable, Sendable, Equatable {
    public var schemaVersion: Int
    public var sourceFileName: String
    public var sourceSHA256: String
    public var sliceFileName: String
    public var sliceAddress: String
    public var sliceFileOffset: Int
    public var sliceLength: Int
    public var suggestedKind: String
    public var copperPaletteRGB12: [String]?
    public var inferredBitplanes: Int?
    public var inferredAudioPeriod: UInt16?
    public var inferredSampleRateHz: Int?
    public var inferredVolume: UInt16?

    public init(
        schemaVersion: Int = 1,
        sourceFileName: String,
        sourceSHA256: String,
        sliceFileName: String,
        sliceAddress: String,
        sliceFileOffset: Int,
        sliceLength: Int,
        suggestedKind: String,
        copperPaletteRGB12: [String]? = nil,
        inferredBitplanes: Int? = nil,
        inferredAudioPeriod: UInt16? = nil,
        inferredSampleRateHz: Int? = nil,
        inferredVolume: UInt16? = nil
    ) {
        self.schemaVersion = schemaVersion
        self.sourceFileName = sourceFileName
        self.sourceSHA256 = sourceSHA256
        self.sliceFileName = sliceFileName
        self.sliceAddress = sliceAddress
        self.sliceFileOffset = sliceFileOffset
        self.sliceLength = sliceLength
        self.suggestedKind = suggestedKind
        self.copperPaletteRGB12 = copperPaletteRGB12
        self.inferredBitplanes = inferredBitplanes
        self.inferredAudioPeriod = inferredAudioPeriod
        self.inferredSampleRateHz = inferredSampleRateHz
        self.inferredVolume = inferredVolume
    }
}

public struct RipDeluxeHandoffResult: Sendable {
    public let binaryURL: URL
    public let manifestURL: URL
    public let manifest: RipDeluxeSliceManifest
}

public enum SuiteHandoffExporter {
    public static let palPaulaClock = 3_546_895

    /// Exports either a standalone buildable subroutine slice or the full target assembly for AmigaPlayground.
    public static func exportForAmigaPlayground(
        image: TargetImage,
        project: DisDeluxeProject,
        listing: DisassemblyListing,
        subroutineAddress: UInt32? = nil
    ) -> String {
        guard let subAddr = subroutineAddress,
              let sub = listing.subroutines.first(where: { $0.address == subAddr }) else {
            return AssemblyEmitter.emit(image: image, project: project, listing: listing).source
        }

        var lines: [String] = []
        lines.append("; Exported from DisDeluxe for AmigaPlayground")
        lines.append("; Source: \(image.fileName) — \(sub.name) (\(BinaryRead.formatHex(sub.address)))")
        lines.append("")

        // Emit hardware EQUs for every referenced register inside this subroutine
        var hwEqus = Set<UInt32>()
        var walk = sub.address
        var insts: [M68kInstruction] = []
        while walk < sub.endAddress, let inst = listing.instructions[walk] {
            insts.append(inst)
            for hw in listing.allHardwareAddresses(at: walk) {
                hwEqus.insert(hw)
            }
            walk = inst.nextAddress
        }

        for hw in hwEqus.sorted() {
            if let name = HardwareSymbols.name(forAddress: hw)?
                .replacingOccurrences(of: "+", with: "_PLUS_") {
                let padded = name.padding(toLength: 14, withPad: " ", startingAt: 0)
                lines.append(String(format: "%@ equ $%06x", padded, hw))
            }
        }
        if !hwEqus.isEmpty {
            lines.append("")
        }

        // Emit user EQUs
        for equ in project.equs.sorted(by: { $0.name < $1.name }) {
            lines.append(String(format: "%@ equ $%x", equ.name, equ.value))
        }

        lines.append("")
        lines.append("\tsection code,code")
        lines.append("\(AssemblyEmitter.sanitizeLabel(sub.name)):")

        let formatOptions = M68kFormatOptions(
            resolveSymbol: { addr in
                if addr >= sub.address && addr < sub.endAddress,
                   let lbl = listing.resolvedLabel(at: addr, project: project) {
                    return AssemblyEmitter.sanitizeLabel(lbl)
                }
                return nil
            },
            resolveBranchLabel: { addr in
                if addr >= sub.address && addr < sub.endAddress,
                   let lbl = listing.resolvedLabel(at: addr, project: project) {
                    return AssemblyEmitter.sanitizeLabel(lbl)
                }
                return nil
            },
            resolveHardwareName: { addr in
                HardwareSymbols.name(forAddress: addr)?.replacingOccurrences(of: "+", with: "_PLUS_")
            },
            emitRawWordsForNonCanonical: true
        )

        for inst in insts {
            if inst.address != sub.address,
               let lbl = listing.resolvedLabel(at: inst.address, project: project) {
                lines.append("\(AssemblyEmitter.sanitizeLabel(lbl)):")
            }
            let comment = project.comments[inst.address].map { " ; \($0)" } ?? ""
            let formatted: String
            // Keep external branch/call targets buildable by noting them cleanly as stubs/comments
            switch inst.flow {
            case .call(let t) where t < sub.address || t >= sub.endAddress:
                let targetName = listing.resolvedLabel(at: t, project: project) ?? BinaryRead.formatHex(t)
                formatted = "dc.w \(M68kFormatter.wordList(inst.bytes)) ; external call -> \(targetName)\(comment)"
            case .unconditionalBranch(let t) where t < sub.address || t >= sub.endAddress:
                let targetName = listing.resolvedLabel(at: t, project: project) ?? BinaryRead.formatHex(t)
                formatted = "dc.w \(M68kFormatter.wordList(inst.bytes)) ; external branch -> \(targetName)\(comment)"
            case .conditionalBranch(let t) where t < sub.address || t >= sub.endAddress:
                let targetName = listing.resolvedLabel(at: t, project: project) ?? BinaryRead.formatHex(t)
                formatted = "dc.w \(M68kFormatter.wordList(inst.bytes)) ; external branch -> \(targetName)\(comment)"
            default:
                formatted = M68kFormatter.formatLine(inst, options: formatOptions) + comment
            }
            lines.append("\t\(formatted)")
        }

        return lines.joined(separator: "\n") + "\n"
    }

    /// Exports a raw binary slice + decoupled `rip-manifest.json` sidecar ready for RipDeluxe.
    public static func exportForRipDeluxe(
        image: TargetImage,
        address: UInt32,
        length: Int,
        name: String,
        outputDirectory: URL,
        copperLists: [CopperListReport] = [],
        suggestedKind: String? = nil,
        audioPeriod: UInt16? = nil,
        audioVolume: UInt16? = nil
    ) throws -> RipDeluxeHandoffResult {
        guard length > 0, let slice = image.slice(address: address, length: length) else {
            throw TargetLoaderError.corruptedData(
                "Slice \(BinaryRead.formatHex(address)) (+\(length) B) is outside image bounds."
            )
        }

        try FileManager.default.createDirectory(at: outputDirectory, withIntermediateDirectories: true)
        let safeName = sanitizeFileName(name)
        let binName = "\(safeName).bin"
        let binURL = outputDirectory.appendingPathComponent(binName)
        let manifestURL = outputDirectory.appendingPathComponent("\(safeName).rip-manifest.json")

        try slice.write(to: binURL, options: .atomic)

        // Infer Copper palette/bitplane hints if a Copper list is present
        let primaryCopper = copperLists.first { !$0.palette.isEmpty } ?? copperLists.first
        let paletteHex = primaryCopper?.palette.map { String(format: "$%03X", $0.rgb12) }
        let bitplanes = primaryCopper?.bitplaneDepth

        let resolvedKind: String
        if let suggestedKind {
            resolvedKind = suggestedKind
        } else if audioPeriod != nil {
            resolvedKind = "audio"
        } else if bitplanes != nil || (paletteHex?.isEmpty == false) {
            resolvedKind = "planar"
        } else {
            resolvedKind = "raw"
        }

        let rateHz = audioPeriod.flatMap { $0 > 0 ? (palPaulaClock / Int($0)) : nil }
        let manifest = RipDeluxeSliceManifest(
            sourceFileName: image.fileName,
            sourceSHA256: image.sha256,
            sliceFileName: binName,
            sliceAddress: BinaryRead.formatHex(address),
            sliceFileOffset: image.fileOffset(forAddress: address) ?? 0,
            sliceLength: slice.count,
            suggestedKind: resolvedKind,
            copperPaletteRGB12: (paletteHex?.isEmpty == false) ? paletteHex : nil,
            inferredBitplanes: bitplanes,
            inferredAudioPeriod: audioPeriod,
            inferredSampleRateHz: rateHz,
            inferredVolume: audioVolume
        )

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(manifest).write(to: manifestURL, options: .atomic)

        return RipDeluxeHandoffResult(binaryURL: binURL, manifestURL: manifestURL, manifest: manifest)
    }

    private static func sanitizeFileName(_ raw: String) -> String {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "_-"))
        let cleaned = String(raw.unicodeScalars.map { allowed.contains($0) ? Character($0) : "_" })
            .trimmingCharacters(in: CharacterSet(charactersIn: "_"))
        return cleaned.isEmpty ? "disdeluxe_slice" : cleaned
    }
}
