import Foundation

public struct M68kFormatOptions: Sendable {
    public var resolveSymbol: (@Sendable (UInt32) -> String?)?
    public var resolveBranchLabel: (@Sendable (UInt32) -> String?)?
    public var resolveHardwareName: (@Sendable (UInt32) -> String?)?
    public var emitRawWordsForNonCanonical: Bool
    public var forceNumericAddresses: Bool

    public init(
        resolveSymbol: (@Sendable (UInt32) -> String?)? = nil,
        resolveBranchLabel: (@Sendable (UInt32) -> String?)? = nil,
        resolveHardwareName: (@Sendable (UInt32) -> String?)? = nil,
        emitRawWordsForNonCanonical: Bool = true,
        forceNumericAddresses: Bool = false
    ) {
        self.resolveSymbol = resolveSymbol
        self.resolveBranchLabel = resolveBranchLabel
        self.resolveHardwareName = resolveHardwareName
        self.emitRawWordsForNonCanonical = emitRawWordsForNonCanonical
        self.forceNumericAddresses = forceNumericAddresses
    }
}

public enum M68kFormatter {
    public static func format(
        _ instruction: M68kInstruction,
        options: M68kFormatOptions = M68kFormatOptions()
    ) -> (opcode: String, operands: String) {
        if (!instruction.isCanonical && options.emitRawWordsForNonCanonical) || instruction.flow == .invalid {
            let words = wordList(instruction.bytes)
            return ("dc.w", words)
        }

        let opText = instruction.operands
            .map { formatOperand($0, options: options) }
            .joined(separator: ",")
        return (instruction.fullMnemonic, opText)
    }

    public static func formatLine(
        _ instruction: M68kInstruction,
        options: M68kFormatOptions = M68kFormatOptions()
    ) -> String {
        let (opcode, operands) = format(instruction, options: options)
        if operands.isEmpty {
            return opcode
        }
        return "\(opcode) \(operands)"
    }

    public static func wordList(_ data: Data) -> String {
        var words: [String] = []
        var i = 0
        while i + 2 <= data.count {
            let w = BinaryRead.u16BE(data, at: i) ?? 0
            words.append(String(format: "$%04x", w))
            i += 2
        }
        return words.joined(separator: ",")
    }

    public static func byteList(_ data: Data) -> String {
        data.map { String(format: "$%02x", $0) }.joined(separator: ",")
    }

    public static func formatOperand(_ operand: M68kOperand, options: M68kFormatOptions) -> String {
        switch operand {
        case .ea(let ea):
            return formatEA(ea, options: options)
        case .branchTarget(let target):
            if !options.forceNumericAddresses, let lbl = options.resolveBranchLabel?(target) {
                return lbl
            }
            return String(format: "$%x", target)
        case .quickImm(let val):
            return "#\(val)"
        case .rawImm(let val, let size):
            switch size {
            case .byte: return String(format: "#$%02x", val & 0xFF)
            case .word: return String(format: "#$%04x", val & 0xFFFF)
            case .long: return String(format: "#$%08x", val)
            case .none: return String(format: "#$%x", val)
            }
        case .trapVector(let v):
            return "#\(v)"
        case .rawText(let s):
            return s
        }
    }

    public static func formatEA(_ ea: M68kEffectiveAddress, options: M68kFormatOptions) -> String {
        switch ea {
        case .dataReg(let n):
            return "d\(n)"
        case .addrReg(let n):
            return "a\(n)"
        case .addrInd(let n):
            return "(a\(n))"
        case .addrPostInc(let n):
            return "(a\(n))+"
        case .addrPreDec(let n):
            return "-(a\(n))"
        case .addrDisp(let n, let disp):
            // MUST always keep explicit displacement (including 0(aN)) for bit-exact round-trip
            return "\(disp)(a\(n))"
        case .addrIndex(let n, let disp, let idx, let size):
            return "\(disp)(a\(n),\(idx.name)\(size.suffix))"
        case .absShort(let w):
            let full = UInt32(bitPattern: Int32(w)) & 0x00FF_FFFF
            if !options.forceNumericAddresses, let sym = options.resolveSymbol?(full) {
                return "(\(sym)).w"
            }
            return String(format: "($%04x).w", UInt16(bitPattern: w))
        case .absLong(let l):
            if !options.forceNumericAddresses, let sym = options.resolveSymbol?(l) {
                return "(\(sym)).l"
            }
            if !options.forceNumericAddresses, let hw = options.resolveHardwareName?(l) {
                return "(\(hw)).l"
            }
            return String(format: "($%08x).l", l)
        case .pcDisp(_, _, let target):
            let masked = target & 0x00FF_FFFF
            if !options.forceNumericAddresses, let sym = options.resolveSymbol?(masked) {
                return "\(sym)(pc)"
            }
            return String(format: "($%x)(pc)", masked)
        case .pcIndex(_, let idx, let size, _, let target):
            let masked = target & 0x00FF_FFFF
            if !options.forceNumericAddresses, let sym = options.resolveSymbol?(masked) {
                return "\(sym)(pc,\(idx.name)\(size.suffix))"
            }
            return String(format: "($%x)(pc,\(idx.name)\(size.suffix))", masked)
        case .immediate(let val, let size):
            switch size {
            case .byte: return String(format: "#$%02x", val & 0xFF)
            case .word: return String(format: "#$%04x", val & 0xFFFF)
            case .long: return String(format: "#$%08x", val)
            case .none: return String(format: "#$%x", val)
            }
        case .registerList(let mask, let reversed):
            return formatRegisterList(mask, reversed: reversed)
        case .sr:
            return "sr"
        case .ccr:
            return "ccr"
        case .usp:
            return "usp"
        }
    }

    public static func formatRegisterList(_ mask: UInt16, reversed: Bool) -> String {
        if mask == 0 { return "#0" }
        var bits = [Bool](repeating: false, count: 16)
        for i in 0..<16 {
            let bitIndex = reversed ? (15 - i) : i
            bits[i] = ((mask >> bitIndex) & 1) != 0
        }

        func regName(_ idx: Int) -> String {
            idx < 8 ? "d\(idx)" : "a\(idx - 8)"
        }

        var parts: [String] = []
        // Emit data registers (0..7) and address registers (8..15) as separate ranges
        for range in [0..<8, 8..<16] {
            var i = range.lowerBound
            while i < range.upperBound {
                if bits[i] {
                    var j = i
                    while j + 1 < range.upperBound && bits[j + 1] {
                        j += 1
                    }
                    if j == i {
                        parts.append(regName(i))
                    } else {
                        parts.append("\(regName(i))-\(regName(j))")
                    }
                    i = j + 1
                } else {
                    i += 1
                }
            }
        }
        return parts.joined(separator: "/")
    }
}
