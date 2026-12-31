import Foundation

public enum M68kDecoder {
    /// Decode one MC68000 instruction at `address` from `image`.
    /// Always returns an instruction consuming at least 2 bytes (invalid instructions emit 2 bytes as `dc.w`).
    public static func decode(from image: TargetImage, at address: UInt32) -> M68kInstruction? {
        guard (address & 1) == 0,
              let seg = image.segment(containing: address) else {
            return nil
        }
        let rel = Int(address &- seg.baseAddress)
        guard rel + 2 <= seg.data.count else { return nil }
        return decode(bytes: seg.data, baseOffset: rel, address: address)
    }

    public static func decode(bytes data: Data, baseOffset: Int, address: UInt32) -> M68kInstruction? {
        guard baseOffset >= 0, baseOffset + 2 <= data.count else { return nil }
        var cursor = baseOffset
        var nonCanonicalReason: String?

        func readU16() -> UInt16? {
            guard cursor + 2 <= data.count else { return nil }
            let s = data.startIndex + cursor
            let v = (UInt16(data[s]) << 8) | UInt16(data[s + 1])
            cursor += 2
            return v
        }

        func readU32() -> UInt32? {
            guard cursor + 4 <= data.count else { return nil }
            let s = data.startIndex + cursor
            let v = (UInt32(data[s]) << 24)
                | (UInt32(data[s + 1]) << 16)
                | (UInt32(data[s + 2]) << 8)
                | UInt32(data[s + 3])
            cursor += 4
            return v
        }

        func rawBytes() -> Data {
            Data(data[(data.startIndex + baseOffset)..<(data.startIndex + cursor)])
        }

        func invalid(_ reason: String = "Illegal or unsupported 68000 opcode") -> M68kInstruction {
            let end = min(baseOffset + 2, data.count)
            let b = Data(data[(data.startIndex + baseOffset)..<(data.startIndex + end)])
            return M68kInstruction(
                address: address,
                bytes: b,
                mnemonic: "dc",
                size: .word,
                flow: .invalid,
                isCanonical: false,
                nonCanonicalReason: reason
            )
        }

        guard let op = readU16() else { return nil }
        let topNibble = (op >> 12) & 0xF

        func readEA(mode: UInt16, reg: UInt16, size: M68kSize) -> M68kEffectiveAddress? {
            switch mode {
            case 0: return .dataReg(UInt8(reg))
            case 1: return .addrReg(UInt8(reg))
            case 2: return .addrInd(UInt8(reg))
            case 3: return .addrPostInc(UInt8(reg))
            case 4: return .addrPreDec(UInt8(reg))
            case 5:
                guard let ext = readU16() else { return nil }
                return .addrDisp(UInt8(reg), Int16(bitPattern: ext))
            case 6:
                guard let ext = readU16() else { return nil }
                // 68000 brief extension word requires bits 10..8 == 0
                if (ext & 0x0700) != 0 {
                    nonCanonicalReason = "68020+ extension word bits set"
                    return nil
                }
                let isAddr = (ext & 0x8000) != 0
                let idxRegNum = UInt8((ext >> 12) & 0x7)
                let idxSize: M68kSize = (ext & 0x0800) != 0 ? .long : .word
                let disp = Int8(bitPattern: UInt8(ext & 0xFF))
                return .addrIndex(UInt8(reg), disp, isAddr ? .address(idxRegNum) : .data(idxRegNum), idxSize)
            case 7:
                switch reg {
                case 0:
                    guard let ext = readU16() else { return nil }
                    return .absShort(Int16(bitPattern: ext))
                case 1:
                    guard let ext = readU32() else { return nil }
                    return .absLong(ext)
                case 2:
                    let pcAddr = address &+ UInt32(cursor - baseOffset)
                    guard let ext = readU16() else { return nil }
                    let disp = Int16(bitPattern: ext)
                    let target = UInt32(bitPattern: Int32(bitPattern: pcAddr) &+ Int32(disp))
                    return .pcDisp(disp, pcAddress: pcAddr, targetAddress: target)
                case 3:
                    let pcAddr = address &+ UInt32(cursor - baseOffset)
                    guard let ext = readU16() else { return nil }
                    if (ext & 0x0700) != 0 {
                        nonCanonicalReason = "68020+ PC-index extension word bits set"
                        return nil
                    }
                    let isAddr = (ext & 0x8000) != 0
                    let idxRegNum = UInt8((ext >> 12) & 0x7)
                    let idxSize: M68kSize = (ext & 0x0800) != 0 ? .long : .word
                    let disp = Int8(bitPattern: UInt8(ext & 0xFF))
                    let target = UInt32(bitPattern: Int32(bitPattern: pcAddr) &+ Int32(disp))
                    return .pcIndex(disp, isAddr ? .address(idxRegNum) : .data(idxRegNum), idxSize, pcAddress: pcAddr, targetAddress: target)
                case 4:
                    switch size {
                    case .byte:
                        guard let ext = readU16() else { return nil }
                        if (ext & 0xFF00) != 0 {
                            nonCanonicalReason = "Non-zero upper byte in byte immediate"
                        }
                        return .immediate(UInt32(ext & 0xFF), .byte)
                    case .word:
                        guard let ext = readU16() else { return nil }
                        return .immediate(UInt32(ext), .word)
                    case .long:
                        guard let ext = readU32() else { return nil }
                        return .immediate(ext, .long)
                    case .none:
                        return nil
                    }
                default:
                    return nil
                }
            default:
                return nil
            }
        }

        func isValidEA(_ ea: M68kEffectiveAddress, _ category: EACategory) -> Bool {
            switch category {
            case .any:
                return true
            case .data:
                if case .addrReg = ea { return false }
                return true
            case .memory:
                switch ea {
                case .dataReg, .addrReg: return false
                default: return true
                }
            case .control:
                switch ea {
                case .addrInd, .addrDisp, .addrIndex, .absShort, .absLong, .pcDisp, .pcIndex:
                    return true
                default:
                    return false
                }
            case .alterable:
                switch ea {
                case .pcDisp, .pcIndex, .immediate: return false
                default: return true
                }
            case .dataAlterable:
                switch ea {
                case .addrReg, .pcDisp, .pcIndex, .immediate: return false
                default: return true
                }
            case .memoryAlterable:
                switch ea {
                case .dataReg, .addrReg, .pcDisp, .pcIndex, .immediate: return false
                default: return true
                }
            case .controlAlterable:
                switch ea {
                case .addrInd, .addrDisp, .addrIndex, .absShort, .absLong:
                    return true
                default:
                    return false
                }
            case .controlOrPostInc:
                switch ea {
                case .addrInd, .addrPostInc, .addrDisp, .addrIndex, .absShort, .absLong, .pcDisp, .pcIndex:
                    return true
                default:
                    return false
                }
            case .controlAltOrPreDec:
                switch ea {
                case .addrInd, .addrPreDec, .addrDisp, .addrIndex, .absShort, .absLong:
                    return true
                default:
                    return false
                }
            }
        }

        func makeInst(
            _ mnemonic: String,
            size: M68kSize = .none,
            operands: [M68kOperand] = [],
            branchSizeSuffix: String? = nil,
            flow: M68kFlowKind = .sequential,
            isPrivileged: Bool = false
        ) -> M68kInstruction {
            let bytes = rawBytes()
            var refs: [UInt32] = []
            var hwRefs: [UInt32] = []
            var lvoOffset: Int16?

            for opItem in operands {
                switch opItem {
                case .branchTarget(let t):
                    refs.append(t)
                case .ea(let ea):
                    if let addr = ea.absoluteAddress {
                        let masked = addr & 0x00FF_FFFF
                        if HardwareSymbols.isHardwareAddress(masked) {
                            hwRefs.append(masked)
                        } else {
                            refs.append(masked)
                        }
                    }
                    if case .addrDisp(6, let disp) = ea, disp < 0, (mnemonic == "jsr" || mnemonic == "jmp") {
                        lvoOffset = disp
                    }
                default:
                    break
                }
            }

            let canonical = (nonCanonicalReason == nil)
            return M68kInstruction(
                address: address,
                bytes: bytes,
                mnemonic: mnemonic,
                size: size,
                operands: operands,
                branchSizeSuffix: branchSizeSuffix,
                flow: flow,
                referencedAddresses: refs,
                hardwareAddresses: hwRefs,
                lvoOffset: lvoOffset,
                isCanonical: canonical,
                nonCanonicalReason: nonCanonicalReason,
                isPrivileged: isPrivileged
            )
        }

        func decodeSize012(_ bits: UInt16) -> M68kSize? {
            switch bits & 3 {
            case 0: .byte
            case 1: .word
            case 2: .long
            default: nil
            }
        }

        let srcMode = (op >> 3) & 0x7
        let srcReg = op & 0x7
        let hiReg = (op >> 9) & 0x7

        switch topNibble {
        // MARK: Group 0x0 — Bit manipulation / MOVEP / Immediate
        case 0x0:
            // MOVEP: 0000 reg 1xx 001 reg
            if (op & 0x0138) == 0x0108 {
                let opmode = (op >> 6) & 0x7
                guard opmode >= 4 else { return invalid() }
                let size: M68kSize = (opmode & 1) == 0 ? .word : .long
                let memToReg = (opmode & 2) == 0
                guard let ext = readU16() else { return invalid() }
                let disp = Int16(bitPattern: ext)
                let dReg = M68kOperand.ea(.dataReg(UInt8(hiReg)))
                let aDisp = M68kOperand.ea(.addrDisp(UInt8(srcReg), disp))
                return makeInst("movep", size: size, operands: memToReg ? [aDisp, dReg] : [dReg, aDisp])
            }
            // Dynamic bit ops: 0000 reg 1tt ea
            if (op & 0x0100) != 0 {
                let typeBits = (op >> 6) & 0x3
                let mnemonic: String
                let category: EACategory
                switch typeBits {
                case 0: mnemonic = "btst"; category = .data
                case 1: mnemonic = "bchg"; category = .dataAlterable
                case 2: mnemonic = "bclr"; category = .dataAlterable
                default: mnemonic = "bset"; category = .dataAlterable
                }
                let size: M68kSize = (srcMode == 0) ? .long : .byte
                guard let ea = readEA(mode: srcMode, reg: srcReg, size: size), isValidEA(ea, category) else {
                    return invalid()
                }
                // Bit ops on Dn are unsized (long implied); memory is byte
                return makeInst(mnemonic, size: .none, operands: [.ea(.dataReg(UInt8(hiReg))), .ea(ea)])
            }
            // Static bit ops: 0000 1000 tt ea
            if (op & 0x0F00) == 0x0800 {
                let typeBits = (op >> 6) & 0x3
                let mnemonic: String
                let category: EACategory
                switch typeBits {
                case 0: mnemonic = "btst"; category = .data
                case 1: mnemonic = "bchg"; category = .dataAlterable
                case 2: mnemonic = "bclr"; category = .dataAlterable
                default: mnemonic = "bset"; category = .dataAlterable
                }
                guard let bitExt = readU16() else { return invalid() }
                if (bitExt & 0xFF00) != 0 {
                    nonCanonicalReason = "Non-zero upper byte in bit-number immediate"
                }
                let eaSize: M68kSize = (srcMode == 0) ? .long : .byte
                guard let ea = readEA(mode: srcMode, reg: srcReg, size: eaSize), isValidEA(ea, category) else {
                    return invalid()
                }
                // Reject immediate destination on static BTST (illegal on 68000)
                if case .immediate = ea { return invalid() }
                let bitNum = UInt32(bitExt & 0xFF)
                return makeInst(mnemonic, size: .none, operands: [.rawImm(bitNum, .byte), .ea(ea)])
            }
            // ORI / ANDI / SUBI / ADDI / EORI / CMPI
            let immOp = (op >> 8) & 0xF
            let immMnemonic: String
            switch immOp {
            case 0x0: immMnemonic = "ori"
            case 0x2: immMnemonic = "andi"
            case 0x4: immMnemonic = "subi"
            case 0x6: immMnemonic = "addi"
            case 0xA: immMnemonic = "eori"
            case 0xC: immMnemonic = "cmpi"
            default: return invalid()
            }
            // Special CCR/SR forms for ORI/ANDI/EORI
            if (op & 0xFF) == 0x3C && (immOp == 0x0 || immOp == 0x2 || immOp == 0xA) {
                guard let ext = readU16() else { return invalid() }
                if (ext & 0xFF00) != 0 {
                    nonCanonicalReason = "Non-zero upper byte in CCR immediate"
                }
                return makeInst(immMnemonic, size: .byte, operands: [.rawImm(UInt32(ext & 0xFF), .byte), .ea(.ccr)])
            }
            if (op & 0xFF) == 0x7C && (immOp == 0x0 || immOp == 0x2 || immOp == 0xA) {
                guard let ext = readU16() else { return invalid() }
                return makeInst(immMnemonic, size: .word, operands: [.rawImm(UInt32(ext), .word), .ea(.sr)], isPrivileged: true)
            }
            guard let size = decodeSize012((op >> 6) & 0x3) else { return invalid() }
            let immVal: UInt32
            switch size {
            case .byte:
                guard let ext = readU16() else { return invalid() }
                if (ext & 0xFF00) != 0 {
                    nonCanonicalReason = "Non-zero upper byte in immediate .b"
                }
                immVal = UInt32(ext & 0xFF)
            case .word:
                guard let ext = readU16() else { return invalid() }
                immVal = UInt32(ext)
            case .long:
                guard let ext = readU32() else { return invalid() }
                immVal = ext
            case .none:
                return invalid()
            }
            guard let ea = readEA(mode: srcMode, reg: srcReg, size: size) else { return invalid() }
            if immOp == 0xC {
                // CMPI allows data alterable on 68000 (PC-rel / #imm are 68020+)
                guard isValidEA(ea, .dataAlterable) else { return invalid() }
            } else {
                guard isValidEA(ea, .dataAlterable) else { return invalid() }
            }
            return makeInst(immMnemonic, size: size, operands: [.rawImm(immVal, size), .ea(ea)])

        // MARK: Groups 0x1, 0x2, 0x3 — MOVE / MOVEA
        case 0x1, 0x2, 0x3:
            let size: M68kSize = (topNibble == 0x1) ? .byte : ((topNibble == 0x3) ? .word : .long)
            let dstReg = (op >> 9) & 0x7
            let dstMode = (op >> 6) & 0x7
            guard let srcEA = readEA(mode: srcMode, reg: srcReg, size: size) else { return invalid() }
            if size == .byte, case .addrReg = srcEA { return invalid() }
            if dstMode == 1 {
                guard size != .byte else { return invalid() }
                return makeInst("movea", size: size, operands: [.ea(srcEA), .ea(.addrReg(UInt8(dstReg)))])
            }
            guard let dstEA = readEA(mode: dstMode, reg: dstReg, size: size), isValidEA(dstEA, .dataAlterable) else {
                return invalid()
            }
            return makeInst("move", size: size, operands: [.ea(srcEA), .ea(dstEA)])

        // MARK: Group 0x4 — Miscellaneous
        case 0x4:
            // Check exact single-word opcodes first
            switch op {
            case 0x4AFC: return makeInst("illegal")
            case 0x4E70: return makeInst("reset", isPrivileged: true)
            case 0x4E71: return makeInst("nop")
            case 0x4E72:
                guard let ext = readU16() else { return invalid() }
                return makeInst("stop", operands: [.rawImm(UInt32(ext), .word)], isPrivileged: true)
            case 0x4E73: return makeInst("rte", flow: .return, isPrivileged: true)
            case 0x4E75: return makeInst("rts", flow: .return)
            case 0x4E76: return makeInst("trapv")
            case 0x4E77: return makeInst("rtr", flow: .return)
            default: break
            }

            // TRAP #vector: 0100 1110 0100 vvvv
            if (op & 0xFFF0) == 0x4E40 {
                return makeInst("trap", operands: [.trapVector(UInt8(op & 0xF))], flow: .trap)
            }
            // LINK An,#disp: 0100 1110 0101 0rrr
            if (op & 0xFFF8) == 0x4E50 {
                guard let ext = readU16() else { return invalid() }
                let disp = Int16(bitPattern: ext)
                return makeInst("link", operands: [.ea(.addrReg(UInt8(op & 7))), .rawImm(UInt32(UInt16(bitPattern: disp)), .word)])
            }
            // UNLK An: 0100 1110 0101 1rrr
            if (op & 0xFFF8) == 0x4E58 {
                return makeInst("unlk", operands: [.ea(.addrReg(UInt8(op & 7)))])
            }
            // MOVE USP: 0100 1110 0110 drrr
            if (op & 0xFFF0) == 0x4E60 {
                let toAddr = (op & 0x0008) != 0
                let aReg = M68kOperand.ea(.addrReg(UInt8(op & 7)))
                return makeInst("move", size: .long, operands: toAddr ? [.ea(.usp), aReg] : [aReg, .ea(.usp)], isPrivileged: true)
            }
            // JSR: 0100 1110 10 ea
            if (op & 0xFFC0) == 0x4E80 {
                guard let ea = readEA(mode: srcMode, reg: srcReg, size: .long), isValidEA(ea, .control) else {
                    return invalid()
                }
                let flow: M68kFlowKind
                switch ea {
                case .absShort(let w):
                    let t = UInt32(bitPattern: Int32(w)) & 0x00FF_FFFF
                    flow = (t & 1) == 0 ? .call(t) : .invalid
                case .absLong(let l):
                    let t = l & 0x00FF_FFFF
                    flow = (t & 1) == 0 ? .call(t) : .invalid
                case .pcDisp(_, _, let target):
                    let t = target & 0x00FF_FFFF
                    flow = (t & 1) == 0 ? .call(t) : .invalid
                default:
                    flow = .indirectCall
                }
                return makeInst("jsr", operands: [.ea(ea)], flow: flow)
            }
            // JMP: 0100 1110 11 ea
            if (op & 0xFFC0) == 0x4EC0 {
                guard let ea = readEA(mode: srcMode, reg: srcReg, size: .long), isValidEA(ea, .control) else {
                    return invalid()
                }
                let flow: M68kFlowKind
                switch ea {
                case .absShort(let w):
                    let t = UInt32(bitPattern: Int32(w)) & 0x00FF_FFFF
                    flow = (t & 1) == 0 ? .unconditionalBranch(t) : .invalid
                case .absLong(let l):
                    let t = l & 0x00FF_FFFF
                    flow = (t & 1) == 0 ? .unconditionalBranch(t) : .invalid
                case .pcDisp(_, _, let target):
                    let t = target & 0x00FF_FFFF
                    flow = (t & 1) == 0 ? .unconditionalBranch(t) : .invalid
                default:
                    flow = .indirectBranch
                }
                return makeInst("jmp", operands: [.ea(ea)], flow: flow)
            }
            // LEA: 0100 rrr 111 ea
            if (op & 0xF1C0) == 0x41C0 {
                guard let ea = readEA(mode: srcMode, reg: srcReg, size: .long), isValidEA(ea, .control) else {
                    return invalid()
                }
                return makeInst("lea", operands: [.ea(ea), .ea(.addrReg(UInt8(hiReg)))])
            }
            // CHK.W: 0100 rrr 110 ea
            if (op & 0xF1C0) == 0x4180 {
                guard let ea = readEA(mode: srcMode, reg: srcReg, size: .word), isValidEA(ea, .data) else {
                    return invalid()
                }
                return makeInst("chk", size: .word, operands: [.ea(ea), .ea(.dataReg(UInt8(hiReg)))])
            }
            // MOVE from SR: 0100 0000 11 ea
            if (op & 0xFFC0) == 0x40C0 {
                guard let ea = readEA(mode: srcMode, reg: srcReg, size: .word), isValidEA(ea, .dataAlterable) else {
                    return invalid()
                }
                return makeInst("move", size: .word, operands: [.ea(.sr), .ea(ea)])
            }
            // MOVE to CCR: 0100 0100 11 ea
            if (op & 0xFFC0) == 0x44C0 {
                guard let ea = readEA(mode: srcMode, reg: srcReg, size: .word), isValidEA(ea, .data) else {
                    return invalid()
                }
                return makeInst("move", size: .word, operands: [.ea(ea), .ea(.ccr)])
            }
            // MOVE to SR: 0100 0110 11 ea
            if (op & 0xFFC0) == 0x46C0 {
                guard let ea = readEA(mode: srcMode, reg: srcReg, size: .word), isValidEA(ea, .data) else {
                    return invalid()
                }
                return makeInst("move", size: .word, operands: [.ea(ea), .ea(.sr)], isPrivileged: true)
            }
            // NEGX / CLR / NEG / NOT
            let singleOp = (op >> 8) & 0xF
            if singleOp == 0x0 || singleOp == 0x2 || singleOp == 0x4 || singleOp == 0x6 {
                let mnem: String
                switch singleOp {
                case 0x0: mnem = "negx"
                case 0x2: mnem = "clr"
                case 0x4: mnem = "neg"
                default: mnem = "not"
                }
                guard let size = decodeSize012((op >> 6) & 0x3),
                      let ea = readEA(mode: srcMode, reg: srcReg, size: size),
                      isValidEA(ea, .dataAlterable) else {
                    return invalid()
                }
                return makeInst(mnem, size: size, operands: [.ea(ea)])
            }
            // NBCD: 0100 1000 00 ea
            if (op & 0xFFC0) == 0x4800 {
                guard let ea = readEA(mode: srcMode, reg: srcReg, size: .byte), isValidEA(ea, .dataAlterable) else {
                    return invalid()
                }
                return makeInst("nbcd", size: .byte, operands: [.ea(ea)])
            }
            // SWAP: 0100 1000 0100 0rrr
            if (op & 0xFFF8) == 0x4840 {
                return makeInst("swap", operands: [.ea(.dataReg(UInt8(op & 7)))])
            }
            // PEA: 0100 1000 01 ea
            if (op & 0xFFC0) == 0x4840 {
                guard let ea = readEA(mode: srcMode, reg: srcReg, size: .long), isValidEA(ea, .control) else {
                    return invalid()
                }
                return makeInst("pea", operands: [.ea(ea)])
            }
            // EXT.W / EXT.L
            if (op & 0xFFF8) == 0x4880 {
                return makeInst("ext", size: .word, operands: [.ea(.dataReg(UInt8(op & 7)))])
            }
            if (op & 0xFFF8) == 0x48C0 {
                return makeInst("ext", size: .long, operands: [.ea(.dataReg(UInt8(op & 7)))])
            }
            // MOVEM reg->mem: 0100 1000 1s ea
            if (op & 0xFF80) == 0x4880 {
                let size: M68kSize = (op & 0x0040) != 0 ? .long : .word
                guard let mask = readU16() else { return invalid() }
                guard let ea = readEA(mode: srcMode, reg: srcReg, size: size), isValidEA(ea, .controlAltOrPreDec) else {
                    return invalid()
                }
                if mask == 0 {
                    nonCanonicalReason = "Empty MOVEM register list"
                }
                return makeInst("movem", size: size, operands: [.ea(.registerList(mask, reversed: ea.isMemoryPreDec)), .ea(ea)])
            }
            // MOVEM mem->reg: 0100 1100 1s ea
            if (op & 0xFF80) == 0x4C80 {
                let size: M68kSize = (op & 0x0040) != 0 ? .long : .word
                guard let mask = readU16() else { return invalid() }
                guard let ea = readEA(mode: srcMode, reg: srcReg, size: size), isValidEA(ea, .controlOrPostInc) else {
                    return invalid()
                }
                if mask == 0 {
                    nonCanonicalReason = "Empty MOVEM register list"
                }
                return makeInst("movem", size: size, operands: [.ea(ea), .ea(.registerList(mask, reversed: false))])
            }
            // TAS: 0100 1010 11 ea
            if (op & 0xFFC0) == 0x4AC0 {
                guard let ea = readEA(mode: srcMode, reg: srcReg, size: .byte), isValidEA(ea, .dataAlterable) else {
                    return invalid()
                }
                return makeInst("tas", size: .byte, operands: [.ea(ea)])
            }
            // TST: 0100 1010 ss ea
            if (op & 0xFF00) == 0x4A00 {
                guard let size = decodeSize012((op >> 6) & 0x3),
                      let ea = readEA(mode: srcMode, reg: srcReg, size: size),
                      isValidEA(ea, .dataAlterable) else {
                    return invalid()
                }
                return makeInst("tst", size: size, operands: [.ea(ea)])
            }
            return invalid()

        // MARK: Group 0x5 — ADDQ / SUBQ / Scc / DBcc
        case 0x5:
            let sizeBits = (op >> 6) & 0x3
            if sizeBits == 3 {
                let cond = M68kCondition(rawValue: UInt8((op >> 8) & 0xF))!
                if srcMode == 1 {
                    // DBcc Dn,<label>
                    let pcAddr = address &+ 2
                    guard let ext = readU16() else { return invalid() }
                    let disp = Int16(bitPattern: ext)
                    let target = UInt32(bitPattern: Int32(bitPattern: pcAddr) &+ Int32(disp)) & 0x00FF_FFFF
                    if (target & 1) != 0 { return invalid("Odd DBcc target") }
                    let mnem = cond == .f ? "dbra" : "db\(cond.suffix)"
                    let flow: M68kFlowKind = cond == .t ? .sequential : .conditionalBranch(target)
                    return makeInst(mnem, operands: [.ea(.dataReg(UInt8(srcReg))), .branchTarget(target)], flow: flow)
                } else {
                    guard let ea = readEA(mode: srcMode, reg: srcReg, size: .byte), isValidEA(ea, .dataAlterable) else {
                        return invalid()
                    }
                    return makeInst("s\(cond.suffix)", operands: [.ea(ea)])
                }
            } else {
                guard let size = decodeSize012(sizeBits) else { return invalid() }
                let rawData = Int((op >> 9) & 0x7)
                let val = rawData == 0 ? 8 : rawData
                let mnem = (op & 0x0100) != 0 ? "subq" : "addq"
                guard let ea = readEA(mode: srcMode, reg: srcReg, size: size), isValidEA(ea, .alterable) else {
                    return invalid()
                }
                if size == .byte, case .addrReg = ea { return invalid() }
                return makeInst(mnem, size: size, operands: [.quickImm(val), .ea(ea)])
            }

        // MARK: Group 0x6 — Bcc / BRA / BSR
        case 0x6:
            let condRaw = UInt8((op >> 8) & 0xF)
            let disp8 = Int8(bitPattern: UInt8(op & 0xFF))
            let pcAddr = address &+ 2
            let target: UInt32
            let suffix: String
            if disp8 == 0 {
                guard let ext = readU16() else { return invalid() }
                let disp16 = Int16(bitPattern: ext)
                target = UInt32(bitPattern: Int32(bitPattern: pcAddr) &+ Int32(disp16)) & 0x00FF_FFFF
                suffix = ".w"
            } else if disp8 == -1 {
                // 68020+ 32-bit displacement — not valid on 68000
                return invalid("68020+ 32-bit branch displacement")
            } else {
                target = UInt32(bitPattern: Int32(bitPattern: pcAddr) &+ Int32(disp8)) & 0x00FF_FFFF
                suffix = ".s"
            }
            if (target & 1) != 0 {
                return invalid("Odd branch target")
            }
            let mnem: String
            let flow: M68kFlowKind
            if condRaw == 0 {
                mnem = "bra"
                flow = .unconditionalBranch(target)
            } else if condRaw == 1 {
                mnem = "bsr"
                flow = .call(target)
            } else {
                let cond = M68kCondition(rawValue: condRaw)!
                mnem = "b\(cond.suffix)"
                flow = .conditionalBranch(target)
            }
            return makeInst(mnem, operands: [.branchTarget(target)], branchSizeSuffix: suffix, flow: flow)

        // MARK: Group 0x7 — MOVEQ
        case 0x7:
            if (op & 0x0100) != 0 { return invalid() }
            let val = Int(Int8(bitPattern: UInt8(op & 0xFF)))
            return makeInst("moveq", operands: [.quickImm(val), .ea(.dataReg(UInt8(hiReg)))])

        // MARK: Group 0x8 — OR / DIVU / DIVS / SBCD
        case 0x8:
            let opmode = (op >> 6) & 0x7
            if opmode == 3 || opmode == 7 {
                guard let ea = readEA(mode: srcMode, reg: srcReg, size: .word), isValidEA(ea, .data) else {
                    return invalid()
                }
                let mnem = (opmode == 3) ? "divu" : "divs"
                return makeInst(mnem, size: .word, operands: [.ea(ea), .ea(.dataReg(UInt8(hiReg)))])
            }
            if opmode == 4 && (srcMode == 0 || srcMode == 1) {
                let src: M68kOperand = srcMode == 0 ? .ea(.dataReg(UInt8(srcReg))) : .ea(.addrPreDec(UInt8(srcReg)))
                let dst: M68kOperand = srcMode == 0 ? .ea(.dataReg(UInt8(hiReg))) : .ea(.addrPreDec(UInt8(hiReg)))
                return makeInst("sbcd", operands: [src, dst])
            }
            return decodeLogicalOrArith("or", op: op, srcMode: srcMode, srcReg: srcReg, hiReg: hiReg, opmode: opmode, readEA: readEA, isValidEA: isValidEA, makeInst: makeInst, invalid: invalid)

        // MARK: Group 0x9 — SUB / SUBA / SUBX
        case 0x9:
            return decodeAddSub("sub", op: op, srcMode: srcMode, srcReg: srcReg, hiReg: hiReg, readEA: readEA, isValidEA: isValidEA, makeInst: makeInst, invalid: invalid)

        // MARK: Group 0xA — Line-A emulator trap
        case 0xA:
            return invalid("Line-A opcode")

        // MARK: Group 0xB — CMP / CMPA / CMPM / EOR
        case 0xB:
            let opmode = (op >> 6) & 0x7
            if opmode == 3 || opmode == 7 {
                let size: M68kSize = (opmode == 3) ? .word : .long
                guard let ea = readEA(mode: srcMode, reg: srcReg, size: size) else { return invalid() }
                return makeInst("cmpa", size: size, operands: [.ea(ea), .ea(.addrReg(UInt8(hiReg)))])
            }
            if opmode < 3 {
                guard let size = decodeSize012(opmode),
                      let ea = readEA(mode: srcMode, reg: srcReg, size: size) else {
                    return invalid()
                }
                if size == .byte, case .addrReg = ea { return invalid() }
                return makeInst("cmp", size: size, operands: [.ea(ea), .ea(.dataReg(UInt8(hiReg)))])
            }
            // opmode 4, 5, 6
            let size = decodeSize012(opmode & 3)!
            if srcMode == 1 {
                return makeInst("cmpm", size: size, operands: [.ea(.addrPostInc(UInt8(srcReg))), .ea(.addrPostInc(UInt8(hiReg)))])
            }
            guard let ea = readEA(mode: srcMode, reg: srcReg, size: size), isValidEA(ea, .dataAlterable) else {
                return invalid()
            }
            return makeInst("eor", size: size, operands: [.ea(.dataReg(UInt8(hiReg))), .ea(ea)])

        // MARK: Group 0xC — AND / MULU / MULS / ABCD / EXG
        case 0xC:
            let opmode = (op >> 6) & 0x7
            if opmode == 3 || opmode == 7 {
                guard let ea = readEA(mode: srcMode, reg: srcReg, size: .word), isValidEA(ea, .data) else {
                    return invalid()
                }
                let mnem = (opmode == 3) ? "mulu" : "muls"
                return makeInst(mnem, size: .word, operands: [.ea(ea), .ea(.dataReg(UInt8(hiReg)))])
            }
            if opmode == 4 && (srcMode == 0 || srcMode == 1) {
                let src: M68kOperand = srcMode == 0 ? .ea(.dataReg(UInt8(srcReg))) : .ea(.addrPreDec(UInt8(srcReg)))
                let dst: M68kOperand = srcMode == 0 ? .ea(.dataReg(UInt8(hiReg))) : .ea(.addrPreDec(UInt8(hiReg)))
                return makeInst("abcd", operands: [src, dst])
            }
            if opmode == 5 && srcMode == 0 {
                return makeInst("exg", operands: [.ea(.dataReg(UInt8(hiReg))), .ea(.dataReg(UInt8(srcReg)))])
            }
            if opmode == 5 && srcMode == 1 {
                return makeInst("exg", operands: [.ea(.addrReg(UInt8(hiReg))), .ea(.addrReg(UInt8(srcReg)))])
            }
            if opmode == 6 && srcMode == 1 {
                return makeInst("exg", operands: [.ea(.dataReg(UInt8(hiReg))), .ea(.addrReg(UInt8(srcReg)))])
            }
            return decodeLogicalOrArith("and", op: op, srcMode: srcMode, srcReg: srcReg, hiReg: hiReg, opmode: opmode, readEA: readEA, isValidEA: isValidEA, makeInst: makeInst, invalid: invalid)

        // MARK: Group 0xD — ADD / ADDA / ADDX
        case 0xD:
            return decodeAddSub("add", op: op, srcMode: srcMode, srcReg: srcReg, hiReg: hiReg, readEA: readEA, isValidEA: isValidEA, makeInst: makeInst, invalid: invalid)

        // MARK: Group 0xE — Shifts & Rotates
        case 0xE:
            let sizeBits = (op >> 6) & 0x3
            let dir = (op & 0x0100) != 0 ? "l" : "r"
            if sizeBits == 3 {
                // Memory shift: 1110 0tt d 11 ea (count 1, size .w)
                guard (op & 0x0800) == 0 else { return invalid() }
                let typeBits = (op >> 9) & 0x3
                let base: String
                switch typeBits {
                case 0: base = "as"
                case 1: base = "ls"
                case 2: base = "rox"
                default: base = "ro"
                }
                guard let ea = readEA(mode: srcMode, reg: srcReg, size: .word), isValidEA(ea, .memoryAlterable) else {
                    return invalid()
                }
                return makeInst(base + dir, size: .word, operands: [.ea(ea)])
            } else {
                guard let size = decodeSize012(sizeBits) else { return invalid() }
                let typeBits = (op >> 3) & 0x3
                let base: String
                switch typeBits {
                case 0: base = "as"
                case 1: base = "ls"
                case 2: base = "rox"
                default: base = "ro"
                }
                let isRegCount = (op & 0x0020) != 0
                let countOperand: M68kOperand
                if isRegCount {
                    countOperand = .ea(.dataReg(UInt8(hiReg)))
                } else {
                    let raw = Int(hiReg)
                    countOperand = .quickImm(raw == 0 ? 8 : raw)
                }
                return makeInst(base + dir, size: size, operands: [countOperand, .ea(.dataReg(UInt8(srcReg)))])
            }

        // MARK: Group 0xF — Line-F / FPU / Coprocessor
        default:
            return invalid("Line-F opcode")
        }
    }

    private enum EACategory {
        case any
        case data
        case memory
        case control
        case alterable
        case dataAlterable
        case memoryAlterable
        case controlAlterable
        case controlOrPostInc
        case controlAltOrPreDec
    }

    private static func decodeLogicalOrArith(
        _ mnemonic: String,
        op: UInt16,
        srcMode: UInt16,
        srcReg: UInt16,
        hiReg: UInt16,
        opmode: UInt16,
        readEA: (UInt16, UInt16, M68kSize) -> M68kEffectiveAddress?,
        isValidEA: (M68kEffectiveAddress, EACategory) -> Bool,
        makeInst: (String, M68kSize, [M68kOperand], String?, M68kFlowKind, Bool) -> M68kInstruction,
        invalid: (String) -> M68kInstruction
    ) -> M68kInstruction {
        let size: M68kSize
        switch opmode & 3 {
        case 0: size = .byte
        case 1: size = .word
        case 2: size = .long
        default: return invalid("Invalid opmode")
        }
        let eaToReg = opmode < 3
        guard let ea = readEA(srcMode, srcReg, size) else { return invalid("Invalid EA") }
        if eaToReg {
            guard isValidEA(ea, .data) else { return invalid("Invalid source EA") }
            return makeInst(mnemonic, size, [.ea(ea), .ea(.dataReg(UInt8(hiReg)))], nil, .sequential, false)
        } else {
            guard isValidEA(ea, .memoryAlterable) else { return invalid("Invalid dest EA") }
            return makeInst(mnemonic, size, [.ea(.dataReg(UInt8(hiReg))), .ea(ea)], nil, .sequential, false)
        }
    }

    private static func decodeAddSub(
        _ mnemonic: String,
        op: UInt16,
        srcMode: UInt16,
        srcReg: UInt16,
        hiReg: UInt16,
        readEA: (UInt16, UInt16, M68kSize) -> M68kEffectiveAddress?,
        isValidEA: (M68kEffectiveAddress, EACategory) -> Bool,
        makeInst: (String, M68kSize, [M68kOperand], String?, M68kFlowKind, Bool) -> M68kInstruction,
        invalid: (String) -> M68kInstruction
    ) -> M68kInstruction {
        let opmode = (op >> 6) & 0x7
        if opmode == 3 || opmode == 7 {
            let size: M68kSize = (opmode == 3) ? .word : .long
            guard let ea = readEA(srcMode, srcReg, size) else { return invalid("Invalid EA") }
            return makeInst(mnemonic + "a", size, [.ea(ea), .ea(.addrReg(UInt8(hiReg)))], nil, .sequential, false)
        }
        let size: M68kSize
        switch opmode & 3 {
        case 0: size = .byte
        case 1: size = .word
        case 2: size = .long
        default: return invalid("Invalid opmode")
        }
        if opmode >= 4 && (srcMode == 0 || srcMode == 1) {
            let src: M68kOperand = srcMode == 0 ? .ea(.dataReg(UInt8(srcReg))) : .ea(.addrPreDec(UInt8(srcReg)))
            let dst: M68kOperand = srcMode == 0 ? .ea(.dataReg(UInt8(hiReg))) : .ea(.addrPreDec(UInt8(hiReg)))
            return makeInst(mnemonic + "x", size, [src, dst], nil, .sequential, false)
        }
        let eaToReg = opmode < 3
        guard let ea = readEA(srcMode, srcReg, size) else { return invalid("Invalid EA") }
        if eaToReg {
            if size == .byte, case .addrReg = ea { return invalid("Byte EA cannot be An") }
            return makeInst(mnemonic, size, [.ea(ea), .ea(.dataReg(UInt8(hiReg)))], nil, .sequential, false)
        } else {
            guard isValidEA(ea, .memoryAlterable) else { return invalid("Invalid dest EA") }
            return makeInst(mnemonic, size, [.ea(.dataReg(UInt8(hiReg))), .ea(ea)], nil, .sequential, false)
        }
    }
}
