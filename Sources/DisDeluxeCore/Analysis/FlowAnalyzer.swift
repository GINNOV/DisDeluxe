import Foundation

public enum XRefKind: String, Codable, Sendable {
    case call
    case branch
    case dataRead
    case dataWrite
    case pointer
    case indirect
}

public struct XRef: Identifiable, Hashable, Codable, Sendable {
    public let from: UInt32
    public let to: UInt32
    public let kind: XRefKind

    public var id: String { "\(from)-\(to)-\(kind.rawValue)" }

    public init(from: UInt32, to: UInt32, kind: XRefKind) {
        self.from = from
        self.to = to
        self.kind = kind
    }
}

public struct SubroutineSummary: Identifiable, Hashable, Sendable {
    public let address: UInt32
    public let name: String
    public let endAddress: UInt32
    public let instructionCount: Int
    public let hardwareTags: [HardwareTag]
    public let callers: [UInt32]
    public let callees: [UInt32]
    public let unresolvedIndirects: [UInt32]

    public var id: UInt32 { address }
}

public enum ListingRowKind: Sendable, Hashable {
    case banner(String)
    case label(String)
    case instruction(opcode: String, operands: String, hwNote: String?, isCanonical: Bool)
    case dataLine(directive: String, valuesText: String, asciiPreview: String)
    case textLine(text: String)
    case copperLine(mnemonic: String, detail: String, colorRGB12: UInt16?)
}

public struct ListingRow: Identifiable, Hashable, Sendable {
    public let id: String
    public let address: UInt32
    public let fileOffset: Int?
    public let bytes: Data
    public let kind: ListingRowKind
    public let comment: String?
    public let hardwareTags: [HardwareTag]
    public let hasUnresolvedIndirect: Bool
}

public struct DisassemblyListing: Sendable {
    public let rows: [ListingRow]
    public let instructions: [UInt32: M68kInstruction]
    public let autoLabels: [UInt32: String]
    public let codeAddresses: Set<UInt32>
    public let subroutines: [SubroutineSummary]
    public let xrefsFrom: [UInt32: [XRef]]
    public let xrefsTo: [UInt32: [XRef]]
    public let issues: [AnnotationIssue]
    public let resolvedHardwareAddresses: [UInt32: [UInt32]]
    public let discoveredCopperAddresses: [UInt32]

    public func resolvedLabel(at address: UInt32, project: DisDeluxeProject) -> String? {
        project.labels[address] ?? autoLabels[address]
    }

    /// Combined direct + base-register-resolved hardware addresses for an instruction.
    public func allHardwareAddresses(at address: UInt32) -> [UInt32] {
        var result: [UInt32] = instructions[address]?.hardwareAddresses ?? []
        if let resolved = resolvedHardwareAddresses[address] {
            for r in resolved where !result.contains(r) {
                result.append(r)
            }
        }
        return result
    }
}

public enum FlowAnalyzer {
    public static func analyze(image: TargetImage, project: DisDeluxeProject) -> DisassemblyListing {
        var instructions: [UInt32: M68kInstruction] = [:]
        var coveredBytes = Set<UInt32>()
        var branchTargets = Set<UInt32>()
        var callTargets = Set<UInt32>()
        var dataTargets = Set<UInt32>()
        var xrefsFrom: [UInt32: [XRef]] = [:]
        var xrefsTo: [UInt32: [XRef]] = [:]
        var issues: [AnnotationIssue] = []
        var resolvedHardwareAddresses: [UInt32: [UInt32]] = [:]
        var discoveredCopperSet = Set<UInt32>()

        func isForcedNonCode(_ addr: UInt32) -> Bool {
            if let ov = project.regionOverride(at: addr) {
                return !ov.kind.isCode
            }
            return false
        }

        // Seed worklist from project entry points, explicit .code overrides, jump tables, and resolved indirects
        var worklist: [UInt32] = []
        var queued = Set<UInt32>()

        func enqueue(_ addr: UInt32, isCall: Bool = false) {
            let masked = addr & 0x00FF_FFFF
            guard (masked & 1) == 0,
                  image.containsAddress(masked),
                  !isForcedNonCode(masked) else { return }
            if isCall { callTargets.insert(masked) }
            if queued.insert(masked).inserted {
                worklist.append(masked)
            }
        }

        for entry in project.entryPoints {
            enqueue(entry, isCall: true)
        }
        for region in project.regions where region.kind.isCode {
            enqueue(region.start, isCall: true)
        }
        for jt in project.jumpTables {
            let targets = resolveJumpTableTargets(jt, in: image)
            for t in targets {
                enqueue(t, isCall: true)
                let xr = XRef(from: jt.tableAddress, to: t, kind: .pointer)
                xrefsFrom[jt.tableAddress, default: []].append(xr)
                xrefsTo[t, default: []].append(xr)
            }
        }
        for (callAddr, targets) in project.indirectTargets {
            for t in targets {
                enqueue(t, isCall: true)
                let xr = XRef(from: callAddr, to: t, kind: .indirect)
                xrefsFrom[callAddr, default: []].append(xr)
                xrefsTo[t, default: []].append(xr)
            }
        }

        // Recursive-descent decode with per-block constant address-register tracking
        while let startAddr = worklist.popLast() {
            var addr = startAddr
            var constAddrReg: [UInt8: UInt32] = [:]

            while image.containsAddress(addr) && !isForcedNonCode(addr) && instructions[addr] == nil {
                if coveredBytes.contains(addr) { break }
                guard let inst = M68kDecoder.decode(from: image, at: addr) else { break }
                if inst.flow == .invalid {
                    break
                }
                var collides = false
                for offset in 0..<inst.length {
                    let bAddr = addr &+ UInt32(offset)
                    if isForcedNonCode(bAddr) || coveredBytes.contains(bAddr) {
                        collides = true
                        break
                    }
                }
                if collides { break }

                instructions[addr] = inst
                for offset in 0..<inst.length {
                    coveredBytes.insert(addr &+ UInt32(offset))
                }

                // Resolve displacement-based hardware accesses via tracked constant address registers
                var resolvedForInst: [UInt32] = []
                var writesCopperPtr = false
                for op in inst.operands {
                    if case .ea(.addrDisp(let reg, let disp)) = op, let base = constAddrReg[reg] {
                        let eff = UInt32(bitPattern: Int32(bitPattern: base) &+ Int32(disp)) & 0x00FF_FFFF
                        if HardwareSymbols.isHardwareAddress(eff) {
                            if !inst.hardwareAddresses.contains(eff) && !resolvedForInst.contains(eff) {
                                resolvedForInst.append(eff)
                            }
                            if eff == 0x00DF_F080 || eff == 0x00DF_F084 {
                                writesCopperPtr = true
                            }
                        }
                    } else if case .ea(let ea) = op, let abs = ea.absoluteAddress {
                        let masked = abs & 0x00FF_FFFF
                        if masked == 0x00DF_F080 || masked == 0x00DF_F084 {
                            writesCopperPtr = true
                        }
                    }
                }
                if !resolvedForInst.isEmpty {
                    resolvedHardwareAddresses[addr] = resolvedForInst
                }

                // Detect Copper list pointer writes (COP1LCH / COP2LCH) with known in-image source
                if writesCopperPtr, inst.mnemonic == "move", inst.size == .long, inst.operands.count == 2 {
                    let src = inst.operands[0]
                    var candidate: UInt32?
                    switch src {
                    case .ea(.immediate(let val, .long)):
                        candidate = val & 0x00FF_FFFF
                    case .ea(.addrReg(let srcReg)):
                        candidate = constAddrReg[srcReg]
                    default:
                        break
                    }
                    if let c = candidate, (c & 1) == 0, image.containsAddress(c) {
                        discoveredCopperSet.insert(c)
                    }
                }

                // Update tracked constant address registers conservatively
                updateConstAddressRegs(for: inst, regs: &constAddrReg)

                if !inst.isCanonical {
                    issues.append(AnnotationIssue(
                        address: addr,
                        kind: .nonCanonicalEncoding,
                        message: inst.nonCanonicalReason ?? "Emitted as dc.w to preserve exact bytes"
                    ))
                }

                // Collect xrefs
                for ref in inst.referencedAddresses {
                    let xr = XRef(from: addr, to: ref, kind: .dataRead)
                    xrefsFrom[addr, default: []].append(xr)
                    xrefsTo[ref, default: []].append(xr)
                    if image.containsAddress(ref) {
                        dataTargets.insert(ref)
                    }
                }

                switch inst.flow {
                case .sequential, .trap:
                    addr = inst.nextAddress
                case .call(let target):
                    let xr = XRef(from: addr, to: target, kind: .call)
                    xrefsFrom[addr, default: []].append(xr)
                    xrefsTo[target, default: []].append(xr)
                    if image.containsAddress(target) {
                        callTargets.insert(target)
                        enqueue(target, isCall: true)
                    }
                    // Scratch address registers are clobbered across calls
                    constAddrReg.removeValue(forKey: 0)
                    constAddrReg.removeValue(forKey: 1)
                    addr = inst.nextAddress
                case .conditionalBranch(let target):
                    let xr = XRef(from: addr, to: target, kind: .branch)
                    xrefsFrom[addr, default: []].append(xr)
                    xrefsTo[target, default: []].append(xr)
                    if image.containsAddress(target) {
                        branchTargets.insert(target)
                        enqueue(target)
                    }
                    addr = inst.nextAddress
                case .unconditionalBranch(let target):
                    let xr = XRef(from: addr, to: target, kind: .branch)
                    xrefsFrom[addr, default: []].append(xr)
                    xrefsTo[target, default: []].append(xr)
                    if image.containsAddress(target) {
                        branchTargets.insert(target)
                        enqueue(target)
                    }
                    break
                case .indirectCall:
                    if project.indirectTargets[addr]?.isEmpty ?? true {
                        issues.append(AnnotationIssue(
                            address: addr,
                            kind: .unresolvedIndirect,
                            message: "Indirect call \(M68kFormatter.formatLine(inst)) has no resolved targets"
                        ))
                    }
                    constAddrReg.removeValue(forKey: 0)
                    constAddrReg.removeValue(forKey: 1)
                    addr = inst.nextAddress
                case .indirectBranch:
                    if project.indirectTargets[addr]?.isEmpty ?? true {
                        issues.append(AnnotationIssue(
                            address: addr,
                            kind: .unresolvedIndirect,
                            message: "Indirect jump \(M68kFormatter.formatLine(inst)) has no resolved targets"
                        ))
                    }
                    break
                case .return, .invalid:
                    break
                }
                if case .unconditionalBranch = inst.flow { break }
                if case .indirectBranch = inst.flow { break }
                if inst.flow == .return { break }
            }
        }

        // Auto-generate deterministic labels for call/branch/data targets (never colliding with user labels)
        var autoLabels: [UInt32: String] = [:]
        for addr in callTargets.sorted() where project.labels[addr] == nil {
            autoLabels[addr] = String(format: "sub_%06x", addr)
        }
        for addr in branchTargets.sorted() where project.labels[addr] == nil && autoLabels[addr] == nil {
            autoLabels[addr] = String(format: "loc_%06x", addr)
        }
        for addr in dataTargets.sorted() where project.labels[addr] == nil && autoLabels[addr] == nil {
            autoLabels[addr] = String(format: "dat_%06x", addr)
        }

        // Detect orphaned labels/comments sitting inside multi-byte instruction bodies
        for addr in project.labels.keys.sorted() {
            if coveredBytes.contains(addr) && instructions[addr] == nil {
                issues.append(AnnotationIssue(
                    address: addr,
                    kind: .orphanedLabel,
                    message: "Label '\(project.labels[addr] ?? "")' falls inside an instruction body"
                ))
            }
        }
        for addr in project.comments.keys.sorted() {
            if coveredBytes.contains(addr) && instructions[addr] == nil {
                issues.append(AnnotationIssue(
                    address: addr,
                    kind: .orphanedComment,
                    message: "Comment falls inside an instruction body"
                ))
            }
        }

        // Build subroutine summaries + hardware boundary tags (using direct + resolved hardware addresses)
        let sortedSubStarts = callTargets.filter { instructions[$0] != nil }.sorted()
        var subroutines: [SubroutineSummary] = []
        subroutines.reserveCapacity(sortedSubStarts.count)

        for (idx, start) in sortedSubStarts.enumerated() {
            let limit = (idx + 1 < sortedSubStarts.count) ? sortedSubStarts[idx + 1] : image.endAddress
            var count = 0
            var endAddr = start
            var directTags = Set<HardwareTag>()
            var callees = Set<UInt32>()
            var unresolved: [UInt32] = []

            var walk = start
            while walk < limit {
                guard let inst = instructions[walk] else { break }
                count += 1
                endAddr = inst.nextAddress
                var combinedHW = inst.hardwareAddresses
                if let resolved = resolvedHardwareAddresses[walk] {
                    combinedHW.append(contentsOf: resolved)
                }
                for hw in combinedHW {
                    if let t = HardwareSymbols.tag(forAddress: hw) { directTags.insert(t) }
                }
                if inst.lvoOffset != nil {
                    directTags.insert(.osLVO)
                }
                switch inst.flow {
                case .call(let t):
                    callees.insert(t)
                case .indirectCall, .indirectBranch:
                    if project.indirectTargets[walk]?.isEmpty ?? true {
                        unresolved.append(walk)
                    } else if let targets = project.indirectTargets[walk] {
                        callees.formUnion(targets)
                    }
                default:
                    break
                }
                walk = inst.nextAddress
            }

            if directTags.isEmpty { directTags.insert(.pureRAM) }
            let callers = (xrefsTo[start] ?? []).filter { $0.kind == .call || $0.kind == .indirect }.map(\.from)
            let name = project.labels[start] ?? autoLabels[start] ?? String(format: "sub_%06x", start)
            subroutines.append(SubroutineSummary(
                address: start,
                name: name,
                endAddress: endAddr,
                instructionCount: count,
                hardwareTags: directTags.sorted { $0.rawValue < $1.rawValue },
                callers: Array(Set(callers)).sorted(),
                callees: callees.sorted(),
                unresolvedIndirects: unresolved
            ))
        }

        // Build flat listing rows across every segment
        let frozenAutoLabels = autoLabels
        let allLabelAddrs = Set(project.labels.keys).union(frozenAutoLabels.keys)
        let formatOptions = M68kFormatOptions(
            resolveSymbol: { addr in
                project.labels[addr] ?? frozenAutoLabels[addr]
            },
            resolveBranchLabel: { addr in
                project.labels[addr] ?? frozenAutoLabels[addr]
            },
            resolveHardwareName: { addr in
                HardwareSymbols.name(forAddress: addr)
            },
            emitRawWordsForNonCanonical: true
        )

        var rows: [ListingRow] = []
        for seg in image.segments {
            var addr = seg.baseAddress
            let segEnd = seg.endAddress

            while addr < segEnd {
                if let banner = project.banners[addr] {
                    rows.append(ListingRow(
                        id: "ban-\(addr)",
                        address: addr,
                        fileOffset: image.fileOffset(forAddress: addr),
                        bytes: Data(),
                        kind: .banner(banner),
                        comment: nil,
                        hardwareTags: [],
                        hasUnresolvedIndirect: false
                    ))
                }
                if let label = project.labels[addr] ?? frozenAutoLabels[addr] {
                    rows.append(ListingRow(
                        id: "lbl-\(addr)",
                        address: addr,
                        fileOffset: image.fileOffset(forAddress: addr),
                        bytes: Data(),
                        kind: .label(label),
                        comment: nil,
                        hardwareTags: [],
                        hasUnresolvedIndirect: false
                    ))
                }

                if let inst = instructions[addr] {
                    let formatted = M68kFormatter.format(inst, options: formatOptions)
                    var hwTags = Set<HardwareTag>()
                    var notes: [String] = []
                    var combinedHW = inst.hardwareAddresses
                    if let resolved = resolvedHardwareAddresses[addr] {
                        for r in resolved where !combinedHW.contains(r) {
                            combinedHW.append(r)
                        }
                    }
                    for hw in combinedHW {
                        if let name = HardwareSymbols.name(forAddress: hw) {
                            notes.append(name)
                        }
                        if let tag = HardwareSymbols.tag(forAddress: hw) {
                            hwTags.insert(tag)
                        }
                    }
                    if let lvo = inst.lvoOffset {
                        hwTags.insert(.osLVO)
                        if let lvoName = HardwareSymbols.lvoName(forOffset: lvo) {
                            notes.append("\(lvoName)(\(lvo))")
                        }
                    }
                    let unresolved: Bool
                    switch inst.flow {
                    case .indirectCall, .indirectBranch:
                        unresolved = (project.indirectTargets[addr]?.isEmpty ?? true)
                    default:
                        unresolved = false
                    }
                    rows.append(ListingRow(
                        id: "ins-\(addr)",
                        address: addr,
                        fileOffset: image.fileOffset(forAddress: addr),
                        bytes: inst.bytes,
                        kind: .instruction(
                            opcode: formatted.opcode,
                            operands: formatted.operands,
                            hwNote: notes.isEmpty ? nil : notes.joined(separator: ", "),
                            isCanonical: inst.isCanonical
                        ),
                        comment: project.comments[addr],
                        hardwareTags: hwTags.sorted { $0.rawValue < $1.rawValue },
                        hasUnresolvedIndirect: unresolved
                    ))
                    addr = inst.nextAddress
                    continue
                }

                let override = project.regionOverride(at: addr)
                let kind = override?.kind ?? .dataByte
                let maxEnd = min(segEnd, override?.end ?? segEnd)

                if kind == .copperList, (addr & 1) == 0, addr &+ 4 <= maxEnd {
                    let word1 = image.readUInt16(atAddress: addr) ?? 0
                    let word2 = image.readUInt16(atAddress: addr &+ 2) ?? 0
                    let decoded = decodeCopperInstruction(word1: word1, word2: word2)
                    let bytes = image.slice(address: addr, length: 4) ?? Data()
                    rows.append(ListingRow(
                        id: "cop-\(addr)",
                        address: addr,
                        fileOffset: image.fileOffset(forAddress: addr),
                        bytes: bytes,
                        kind: .copperLine(mnemonic: decoded.mnemonic, detail: decoded.detail, colorRGB12: decoded.colorRGB12),
                        comment: project.comments[addr],
                        hardwareTags: [.copper],
                        hasUnresolvedIndirect: false
                    ))
                    addr = addr &+ 4
                    continue
                }

                let unitSize = (kind == .dataLong) ? 4 : ((kind == .dataWord || kind == .jumpTable) ? 2 : 1)
                let chunkLimit = (kind == .text) ? 32 : (unitSize == 4 ? 16 : (unitSize == 2 ? 16 : 8))
                var chunkEnd = addr
                while chunkEnd < maxEnd && Int(chunkEnd &- addr) < chunkLimit {
                    if chunkEnd != addr {
                        if instructions[chunkEnd] != nil
                            || allLabelAddrs.contains(chunkEnd)
                            || project.comments[chunkEnd] != nil
                            || project.banners[chunkEnd] != nil {
                            break
                        }
                    }
                    chunkEnd = chunkEnd &+ 1
                }
                let len = Int(chunkEnd &- addr)
                guard len > 0, let slice = image.slice(address: addr, length: len) else {
                    break
                }

                if kind == .text {
                    let str = String(bytes: slice.map { ($0 >= 0x20 && $0 <= 0x7E) ? $0 : 0x2E }, encoding: .ascii) ?? ""
                    rows.append(ListingRow(
                        id: "txt-\(addr)",
                        address: addr,
                        fileOffset: image.fileOffset(forAddress: addr),
                        bytes: slice,
                        kind: .textLine(text: str),
                        comment: project.comments[addr],
                        hardwareTags: [],
                        hasUnresolvedIndirect: false
                    ))
                } else {
                    let directive: String
                    let valuesText: String
                    if kind == .dataLong && (len % 4) == 0 && (addr & 1) == 0 {
                        directive = "dc.l"
                        var items: [String] = []
                        var i = 0
                        while i + 4 <= slice.count {
                            items.append(String(format: "$%08x", BinaryRead.u32BE(slice, at: i) ?? 0))
                            i += 4
                        }
                        valuesText = items.joined(separator: ",")
                    } else if (kind == .dataWord || kind == .jumpTable) && (len % 2) == 0 && (addr & 1) == 0 {
                        directive = "dc.w"
                        valuesText = M68kFormatter.wordList(slice)
                    } else {
                        directive = "dc.b"
                        valuesText = M68kFormatter.byteList(slice)
                    }
                    let ascii = String(bytes: slice.map { ($0 >= 0x20 && $0 <= 0x7E) ? $0 : 0x2E }, encoding: .ascii) ?? ""
                    rows.append(ListingRow(
                        id: "dat-\(addr)",
                        address: addr,
                        fileOffset: image.fileOffset(forAddress: addr),
                        bytes: slice,
                        kind: .dataLine(directive: directive, valuesText: valuesText, asciiPreview: ascii),
                        comment: project.comments[addr],
                        hardwareTags: [],
                        hasUnresolvedIndirect: false
                    ))
                }
                addr = chunkEnd
            }
        }

        issues.sort { ($0.address, $0.kind.rawValue) < ($1.address, $1.kind.rawValue) }
        return DisassemblyListing(
            rows: rows,
            instructions: instructions,
            autoLabels: autoLabels,
            codeAddresses: coveredBytes,
            subroutines: subroutines,
            xrefsFrom: xrefsFrom,
            xrefsTo: xrefsTo,
            issues: issues,
            resolvedHardwareAddresses: resolvedHardwareAddresses,
            discoveredCopperAddresses: discoveredCopperSet.sorted()
        )
    }

    private static func updateConstAddressRegs(for inst: M68kInstruction, regs: inout [UInt8: UInt32]) {
        switch inst.mnemonic {
        case "lea":
            guard inst.operands.count == 2, case .ea(.addrReg(let dst)) = inst.operands[1] else { return }
            switch inst.operands[0] {
            case .ea(.absLong(let addr)):
                regs[dst] = addr & 0x00FF_FFFF
            case .ea(.absShort(let w)):
                regs[dst] = UInt32(bitPattern: Int32(w)) & 0x00FF_FFFF
            case .ea(.pcDisp(_, _, let target)):
                regs[dst] = target & 0x00FF_FFFF
            default:
                regs.removeValue(forKey: dst)
            }
        case "movea":
            guard inst.operands.count == 2, case .ea(.addrReg(let dst)) = inst.operands[1] else { return }
            if inst.size == .long, case .ea(.immediate(let val, .long)) = inst.operands[0] {
                regs[dst] = val & 0x00FF_FFFF
            } else if case .ea(.addrReg(let src)) = inst.operands[0], let base = regs[src], inst.size == .long {
                regs[dst] = base
            } else {
                regs.removeValue(forKey: dst)
            }
        case "adda", "suba", "addq", "subq":
            if inst.operands.count == 2, case .ea(.addrReg(let dst)) = inst.operands[1] {
                regs.removeValue(forKey: dst)
            }
        case "link", "unlk":
            if case .ea(.addrReg(let dst)) = inst.operands.first {
                regs.removeValue(forKey: dst)
            }
        case "exg":
            for op in inst.operands {
                if case .ea(.addrReg(let dst)) = op {
                    regs.removeValue(forKey: dst)
                }
            }
        case "movem":
            if inst.operands.count == 2, case .ea(.registerList(let mask, let reversed)) = inst.operands[1] {
                for a in 0..<8 {
                    let bitIndex = reversed ? (15 - (8 + a)) : (8 + a)
                    if ((mask >> bitIndex) & 1) != 0 {
                        regs.removeValue(forKey: UInt8(a))
                    }
                }
            }
        case "move":
            if inst.operands.count == 2, case .ea(.usp) = inst.operands[0], case .ea(.addrReg(let dst)) = inst.operands[1] {
                regs.removeValue(forKey: dst)
            }
        default:
            // Any post-inc / pre-dec modifies An
            for op in inst.operands {
                switch op {
                case .ea(.addrPostInc(let r)), .ea(.addrPreDec(let r)):
                    regs.removeValue(forKey: r)
                default:
                    break
                }
            }
        }
    }

    public static func resolveJumpTableTargets(_ jt: JumpTableDef, in image: TargetImage) -> [UInt32] {
        var targets: [UInt32] = []
        targets.reserveCapacity(jt.count)
        for i in 0..<jt.count {
            let entryAddr = jt.tableAddress &+ UInt32(i * jt.entrySize.byteCount)
            let target: UInt32?
            switch jt.entrySize {
            case .byte:
                target = image.readUInt8(atAddress: entryAddr).map {
                    UInt32(bitPattern: Int32(bitPattern: jt.baseAddress) &+ Int32(Int8(bitPattern: $0)))
                }
            case .word:
                target = image.readUInt16(atAddress: entryAddr).map {
                    UInt32(bitPattern: Int32(bitPattern: jt.baseAddress) &+ Int32(Int16(bitPattern: $0)))
                }
            case .long:
                target = image.readUInt32(atAddress: entryAddr)
            }
            if let t = target, image.containsAddress(t), (t & 1) == 0 {
                targets.append(t)
            }
        }
        return targets
    }

    public static func decodeCopperInstruction(word1: UInt16, word2: UInt16) -> (mnemonic: String, detail: String, colorRGB12: UInt16?) {
        if word1 == 0xFFFF && word2 == 0xFFFE {
            return ("END", "$ffff,$fffe", nil)
        }
        if (word1 & 1) == 0 {
            let regOffset = word1 & 0x01FE
            let regName = HardwareSymbols.customRegisterName(for: regOffset) ?? String(format: "$dff%03x", regOffset)
            let color: UInt16? = (regOffset >= 0x180 && regOffset <= 0x1BE) ? (word2 & 0x0FFF) : nil
            return ("MOVE", String(format: "%@ = #$%04x", regName, word2), color)
        } else {
            let vpos = (word1 >> 8) & 0xFF
            let hpos = word1 & 0xFE
            let isSkip = (word2 & 1) != 0
            let mnem = isSkip ? "SKIP" : "WAIT"
            return (mnem, String(format: "v=$%02x, h=$%02x (mask $%04x)", vpos, hpos, word2), nil)
        }
    }
}
