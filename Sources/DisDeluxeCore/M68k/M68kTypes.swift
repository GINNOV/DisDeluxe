import Foundation

public enum M68kSize: String, Codable, Sendable, Hashable {
    case byte
    case word
    case long
    case none

    public var suffix: String {
        switch self {
        case .byte: ".b"
        case .word: ".w"
        case .long: ".l"
        case .none: ""
        }
    }

    public var byteCount: Int {
        switch self {
        case .byte: 1
        case .word: 2
        case .long: 4
        case .none: 0
        }
    }
}

public enum M68kRegKind: Hashable, Codable, Sendable {
    case data(UInt8)
    case address(UInt8)

    public var name: String {
        switch self {
        case .data(let n): "d\(n)"
        case .address(let n): n == 7 ? "a7" : "a\(n)"
        }
    }
}

public enum M68kCondition: UInt8, CaseIterable, Sendable, Hashable {
    case t = 0, f, hi, ls, cc, cs, ne, eq, vc, vs, pl, mi, ge, lt, gt, le

    public var suffix: String {
        switch self {
        case .t: "t"
        case .f: "f"
        case .hi: "hi"
        case .ls: "ls"
        case .cc: "cc"
        case .cs: "cs"
        case .ne: "ne"
        case .eq: "eq"
        case .vc: "vc"
        case .vs: "vs"
        case .pl: "pl"
        case .mi: "mi"
        case .ge: "ge"
        case .lt: "lt"
        case .gt: "gt"
        case .le: "le"
        }
    }
}

public enum M68kEffectiveAddress: Hashable, Sendable {
    case dataReg(UInt8)
    case addrReg(UInt8)
    case addrInd(UInt8)
    case addrPostInc(UInt8)
    case addrPreDec(UInt8)
    case addrDisp(UInt8, Int16)
    case addrIndex(UInt8, Int8, M68kRegKind, M68kSize)
    case absShort(Int16)
    case absLong(UInt32)
    case pcDisp(Int16, pcAddress: UInt32, targetAddress: UInt32)
    case pcIndex(Int8, M68kRegKind, M68kSize, pcAddress: UInt32, targetAddress: UInt32)
    case immediate(UInt32, M68kSize)
    case registerList(UInt16, reversed: Bool)
    case sr
    case ccr
    case usp

    public var absoluteAddress: UInt32? {
        switch self {
        case .absShort(let w):
            return UInt32(bitPattern: Int32(w))
        case .absLong(let l):
            return l
        case .pcDisp(_, _, let target):
            return target
        case .pcIndex(_, _, _, _, let target):
            return target
        default:
            return nil
        }
    }

    public var isMemoryPreDec: Bool {
        if case .addrPreDec = self { return true }
        return false
    }
}

public enum M68kOperand: Hashable, Sendable {
    case ea(M68kEffectiveAddress)
    case branchTarget(UInt32)
    case quickImm(Int)
    case rawImm(UInt32, M68kSize)
    case trapVector(UInt8)
    case rawText(String)
}

public enum M68kFlowKind: Hashable, Sendable {
    case sequential
    case unconditionalBranch(UInt32)
    case conditionalBranch(UInt32)
    case call(UInt32)
    case indirectBranch
    case indirectCall
    case `return`
    case trap
    case invalid
}

public struct M68kInstruction: Sendable, Hashable {
    public let address: UInt32
    public let bytes: Data
    public let mnemonic: String
    public let size: M68kSize
    public let operands: [M68kOperand]
    public let branchSizeSuffix: String?
    public let flow: M68kFlowKind
    public let referencedAddresses: [UInt32]
    public let hardwareAddresses: [UInt32]
    public let lvoOffset: Int16?
    public let isCanonical: Bool
    public let nonCanonicalReason: String?
    public let isPrivileged: Bool

    public var length: Int { bytes.count }
    public var nextAddress: UInt32 { address &+ UInt32(bytes.count) }
    public var fullMnemonic: String {
        if let branchSizeSuffix {
            return mnemonic + branchSizeSuffix
        }
        return mnemonic + size.suffix
    }

    public init(
        address: UInt32,
        bytes: Data,
        mnemonic: String,
        size: M68kSize = .none,
        operands: [M68kOperand] = [],
        branchSizeSuffix: String? = nil,
        flow: M68kFlowKind = .sequential,
        referencedAddresses: [UInt32] = [],
        hardwareAddresses: [UInt32] = [],
        lvoOffset: Int16? = nil,
        isCanonical: Bool = true,
        nonCanonicalReason: String? = nil,
        isPrivileged: Bool = false
    ) {
        self.address = address
        self.bytes = bytes
        self.mnemonic = mnemonic
        self.size = size
        self.operands = operands
        self.branchSizeSuffix = branchSizeSuffix
        self.flow = flow
        self.referencedAddresses = referencedAddresses
        self.hardwareAddresses = hardwareAddresses
        self.lvoOffset = lvoOffset
        self.isCanonical = isCanonical
        self.nonCanonicalReason = nonCanonicalReason
        self.isPrivileged = isPrivileged
    }
}
