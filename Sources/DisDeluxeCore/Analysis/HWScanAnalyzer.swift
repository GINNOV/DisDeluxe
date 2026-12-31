import Foundation

public struct HWScanEntry: Identifiable, Hashable, Codable, Sendable {
    public let address: UInt32
    public let name: String
    public let endAddress: UInt32
    public let instructionCount: Int
    public let directTags: [HardwareTag]
    public let transitiveTags: [HardwareTag]
    public let isPureRAM: Bool
    public let callers: [UInt32]
    public let callees: [UInt32]
    public let unresolvedIndirects: [UInt32]

    public var id: UInt32 { address }
}

public struct HWScanReport: Sendable, Codable {
    public let entries: [HWScanEntry]
    public let pureRAMCount: Int
    public let hardwareTouchingCount: Int
    public let unresolvedIndirectCount: Int
    public let countsByTag: [HardwareTag: Int]

    public init(
        entries: [HWScanEntry],
        pureRAMCount: Int,
        hardwareTouchingCount: Int,
        unresolvedIndirectCount: Int,
        countsByTag: [HardwareTag: Int]
    ) {
        self.entries = entries
        self.pureRAMCount = pureRAMCount
        self.hardwareTouchingCount = hardwareTouchingCount
        self.unresolvedIndirectCount = unresolvedIndirectCount
        self.countsByTag = countsByTag
    }
}

public enum HWScanAnalyzer {
    public static func analyze(listing: DisassemblyListing, project: DisDeluxeProject) -> HWScanReport {
        var directMap: [UInt32: Set<HardwareTag>] = [:]
        var calleeMap: [UInt32: [UInt32]] = [:]

        for sub in listing.subroutines {
            let nonPure = Set(sub.hardwareTags.filter { $0 != .pureRAM })
            directMap[sub.address] = nonPure
            calleeMap[sub.address] = sub.callees
        }

        // Fixed-point propagation across call graph (terminates deterministically even with cycles)
        var transitiveMap = directMap
        var changed = true
        var iterations = 0
        let maxIterations = max(1, listing.subroutines.count + 2)

        while changed && iterations < maxIterations {
            changed = false
            iterations += 1
            for sub in listing.subroutines {
                var current = transitiveMap[sub.address] ?? []
                let before = current.count
                for callee in calleeMap[sub.address] ?? [] {
                    if let calleeTags = transitiveMap[callee] {
                        current.formUnion(calleeTags)
                    }
                }
                if current.count != before {
                    transitiveMap[sub.address] = current
                    changed = true
                }
            }
        }

        var entries: [HWScanEntry] = []
        entries.reserveCapacity(listing.subroutines.count)
        var pureRAMCount = 0
        var hardwareCount = 0
        var unresolvedCount = 0
        var tagCounts: [HardwareTag: Int] = [:]

        for sub in listing.subroutines {
            let direct = (directMap[sub.address] ?? []).sorted { $0.rawValue < $1.rawValue }
            let transitive = (transitiveMap[sub.address] ?? []).sorted { $0.rawValue < $1.rawValue }
            let isPure = direct.isEmpty && transitive.isEmpty && sub.unresolvedIndirects.isEmpty
            if isPure {
                pureRAMCount += 1
                tagCounts[.pureRAM, default: 0] += 1
            } else {
                hardwareCount += 1
                for tag in transitive {
                    tagCounts[tag, default: 0] += 1
                }
            }
            unresolvedCount += sub.unresolvedIndirects.count

            entries.append(HWScanEntry(
                address: sub.address,
                name: project.labels[sub.address] ?? sub.name,
                endAddress: sub.endAddress,
                instructionCount: sub.instructionCount,
                directTags: direct,
                transitiveTags: transitive,
                isPureRAM: isPure,
                callers: sub.callers,
                callees: sub.callees,
                unresolvedIndirects: sub.unresolvedIndirects
            ))
        }

        return HWScanReport(
            entries: entries,
            pureRAMCount: pureRAMCount,
            hardwareTouchingCount: hardwareCount,
            unresolvedIndirectCount: unresolvedCount,
            countsByTag: tagCounts
        )
    }
}
