import Foundation

public struct RAMDiffRun: Identifiable, Hashable, Codable, Sendable {
    public let address: UInt32
    public let length: Int
    public let beforeBytes: Data
    public let afterBytes: Data
    public let label: String?
    public let regionName: String?
    public let referencingCodeAddresses: [UInt32]

    public var id: UInt32 { address }

    public init(
        address: UInt32,
        length: Int,
        beforeBytes: Data,
        afterBytes: Data,
        label: String?,
        regionName: String?,
        referencingCodeAddresses: [UInt32]
    ) {
        self.address = address
        self.length = length
        self.beforeBytes = beforeBytes
        self.afterBytes = afterBytes
        self.label = label
        self.regionName = regionName
        self.referencingCodeAddresses = referencingCodeAddresses
    }
}

public struct RAMDiffReport: Codable, Sendable {
    public let baselineName: String
    public let compareName: String
    public let baseAddress: UInt32
    public let comparedByteCount: Int
    public let changedByteCount: Int
    public let runs: [RAMDiffRun]

    public init(
        baselineName: String,
        compareName: String,
        baseAddress: UInt32,
        comparedByteCount: Int,
        changedByteCount: Int,
        runs: [RAMDiffRun]
    ) {
        self.baselineName = baselineName
        self.compareName = compareName
        self.baseAddress = baseAddress
        self.comparedByteCount = comparedByteCount
        self.changedByteCount = changedByteCount
        self.runs = runs
    }
}

public enum RAMDiffEngine {
    public static func loadRAMBytes(from url: URL) throws -> Data {
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir) else {
            throw TargetLoaderError.missingFile("RAM source not found: \(url.path)")
        }
        if isDir.boolValue {
            return try Data(contentsOf: url.appendingPathComponent("chip.bin"))
        }
        let data = try Data(contentsOf: url)
        if UAESnapshotLoader.isUAESnapshot(data) {
            return try UAESnapshotLoader.load(data: data, fileName: url.lastPathComponent, sourceURL: url).rawBytes
        }
        return data
    }

    public static func diff(
        baseline: Data,
        compare: Data,
        baseAddress: UInt32 = 0,
        baselineName: String = "baseline",
        compareName: String = "compare",
        project: DisDeluxeProject? = nil,
        listing: DisassemblyListing? = nil,
        maxRuns: Int = 256
    ) -> RAMDiffReport {
        let count = min(baseline.count, compare.count)
        let bStart = baseline.startIndex
        let cStart = compare.startIndex

        var changedTotal = 0
        var runs: [RAMDiffRun] = []

        var i = 0
        while i < count {
            if baseline[bStart + i] == compare[cStart + i] {
                i += 1
                continue
            }
            let runStart = i
            while i < count && baseline[bStart + i] != compare[cStart + i] {
                i += 1
            }
            let runLen = i - runStart
            changedTotal += runLen

            if runs.count < maxRuns {
                let startAddr = baseAddress &+ UInt32(runStart)
                let endAddr = startAddr &+ UInt32(runLen)
                let beforeSlice = Data(baseline[(bStart + runStart)..<(bStart + min(i, runStart + 32))])
                let afterSlice = Data(compare[(cStart + runStart)..<(cStart + min(i, runStart + 32))])

                var label: String?
                if let project {
                    label = listing?.resolvedLabel(at: startAddr, project: project) ?? project.labels[startAddr]
                } else {
                    label = listing?.autoLabels[startAddr]
                }
                let regionName = project?.regionOverride(at: startAddr)?.kind.displayName

                var refs = Set<UInt32>()
                if let listing {
                    // Check exact addresses inside the run (capped to 64 bytes for fast lookup)
                    let probeEnd = min(endAddr, startAddr &+ 64)
                    var addr = startAddr
                    while addr < probeEnd {
                        if let xrs = listing.xrefsTo[addr] {
                            for xr in xrs { refs.insert(xr.from) }
                        }
                        addr = addr &+ 1
                    }
                }

                runs.append(RAMDiffRun(
                    address: startAddr,
                    length: runLen,
                    beforeBytes: beforeSlice,
                    afterBytes: afterSlice,
                    label: label,
                    regionName: regionName,
                    referencingCodeAddresses: refs.sorted()
                ))
            }
        }

        return RAMDiffReport(
            baselineName: baselineName,
            compareName: compareName,
            baseAddress: baseAddress,
            comparedByteCount: count,
            changedByteCount: changedTotal,
            runs: runs
        )
    }
}
