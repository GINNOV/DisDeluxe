import Foundation

public struct RootScore: Identifiable, Hashable, Sendable {
    public let address: UInt32
    public let isPlausibleCode: Bool
    public let score: Int
    public let reasons: [String]

    public var id: UInt32 { address }
}

public enum RootQualityScorer {
    public static func score(
        root: UInt32,
        in image: TargetImage,
        project: DisDeluxeProject? = nil,
        maxInstructions: Int = 24
    ) -> RootScore {
        var score = 0
        var reasons: [String] = []

        if (root & 1) != 0 {
            return RootScore(address: root, isPlausibleCode: false, score: -100, reasons: ["Odd address"])
        }
        guard image.containsAddress(root) else {
            return RootScore(address: root, isPlausibleCode: false, score: -100, reasons: ["Outside image bounds"])
        }

        if let region = project?.regionOverride(at: root), !region.kind.isCode {
            return RootScore(address: root, isPlausibleCode: false, score: -80, reasons: ["Inside \(region.kind.displayName) region"])
        }

        // Check if root falls inside a detected embedded HUNK or IFF FORM payload
        for sig in image.signatures {
            if let sigAddr = sig.address {
                switch sig.kind {
                case .amigaHunk:
                    if root >= sigAddr && root < sigAddr &+ 16_384 {
                        score -= 40
                        reasons.append("Near embedded HUNK at \(BinaryRead.formatHex(sigAddr))")
                    }
                case .iffForm:
                    if root >= sigAddr && root < sigAddr &+ 4096 {
                        score -= 35
                        reasons.append("Near embedded IFF at \(BinaryRead.formatHex(sigAddr))")
                    }
                default:
                    break
                }
            }
        }

        // Check leading bytes for classic data-as-code tells
        var addr = root
        var decoded = 0
        var zeroOriCount = 0
        var invalidCount = 0
        var nonCanonicalCount = 0
        var privilegedCount = 0
        var totalBytes = 0
        var asciiBytes = 0
        var hardwareTouches = 0
        var validBranches = 0
        var sawCleanReturn = false

        while decoded < maxInstructions {
            guard let inst = M68kDecoder.decode(from: image, at: addr) else {
                if decoded == 0 {
                    score -= 40
                    reasons.append("Cannot decode at root")
                }
                break
            }

            decoded += 1
            totalBytes += inst.length
            for b in inst.bytes where b >= 0x20 && b <= 0x7E {
                asciiBytes += 1
            }

            if inst.bytes.count == 2 && inst.bytes[inst.bytes.startIndex] == 0x00 && inst.bytes[inst.bytes.startIndex + 1] == 0x00 {
                zeroOriCount += 1
            } else if inst.mnemonic == "ori" && inst.bytes.count == 4 && inst.bytes.allSatisfy({ $0 == 0 }) {
                zeroOriCount += 2
            }

            if inst.flow == .invalid {
                invalidCount += 1
                score -= 25
                if decoded <= 4 {
                    score -= 25
                    reasons.append("Early illegal opcode at \(BinaryRead.formatHex(addr))")
                }
                break
            }
            if !inst.isCanonical {
                nonCanonicalCount += 1
                score -= 10
            }
            if inst.isPrivileged && !["move", "ori", "andi"].contains(inst.mnemonic) {
                privilegedCount += 1
            }
            if !inst.hardwareAddresses.isEmpty {
                hardwareTouches += 1
                score += 4
            }
            if inst.lvoOffset != nil {
                score += 8
            }

            // Reward classic 68000 prologues
            if decoded == 1 && (inst.mnemonic == "movem" || inst.mnemonic == "link") {
                score += 12
                reasons.append("Standard prologue (\(inst.mnemonic))")
            }

            switch inst.flow {
            case .return:
                sawCleanReturn = true
                score += 10
                reasons.append("Clean return (\(inst.mnemonic))")
            case .call(let target), .unconditionalBranch(let target), .conditionalBranch(let target):
                if image.containsAddress(target) && (target & 1) == 0 {
                    validBranches += 1
                    score += 3
                } else if target > 0x00FF_FFFF {
                    score -= 18
                }
            default:
                break
            }

            if inst.flow == .return { break }
            if case .unconditionalBranch = inst.flow { break }
            addr = inst.nextAddress
        }

        if zeroOriCount >= 2 {
            score -= zeroOriCount * 14
            reasons.append("ORI.B #$00,D0 zero-padding run (\(zeroOriCount))")
        }
        if privilegedCount >= 2 {
            score -= privilegedCount * 10
            reasons.append("Unexpected privileged ops (\(privilegedCount))")
        }
        if nonCanonicalCount >= 2 {
            score -= nonCanonicalCount * 8
            reasons.append("Multiple non-canonical opcodes (\(nonCanonicalCount))")
        }
        if totalBytes >= 12 && Double(asciiBytes) / Double(totalBytes) > 0.72 && hardwareTouches == 0 && !sawCleanReturn {
            score -= 22
            reasons.append("High printable ASCII ratio")
        }
        if decoded == 1 && sawCleanReturn {
            // Standalone RTS is valid (stub/handler)
            score += 4
        }
        if hardwareTouches > 0 {
            reasons.append("Touches hardware (\(hardwareTouches))")
        }
        if validBranches > 0 && invalidCount == 0 {
            score += 4
        }

        // Check if this is purely a data-table run of odd values or zeroed words with no control flow
        if decoded == 0 {
            return RootScore(address: root, isPlausibleCode: false, score: -100, reasons: ["No decodable instructions"])
        }

        let plausible = score >= 0 && invalidCount == 0 && zeroOriCount < 2
        return RootScore(address: root, isPlausibleCode: plausible, score: score, reasons: reasons)
    }

    public static func filterCandidateRoots(
        _ roots: [UInt32],
        in image: TargetImage,
        project: DisDeluxeProject? = nil
    ) -> (accepted: [UInt32], rejected: [RootScore]) {
        var accepted: [UInt32] = []
        var rejected: [RootScore] = []
        for root in roots {
            let s = score(root: root, in: image, project: project)
            if s.isPlausibleCode {
                accepted.append(root)
            } else {
                rejected.append(s)
            }
        }
        return (accepted, rejected)
    }
}
