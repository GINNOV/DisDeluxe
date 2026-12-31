import DisDeluxeCore
import Foundation

let args = Array(CommandLine.arguments.dropFirst())

if args.contains("--mcp-server") {
    DisDeluxeMCPServer.runStdio()
}

func flagValue(_ name: String) -> String? {
    guard let idx = args.firstIndex(of: name), idx + 1 < args.count else { return nil }
    return args[idx + 1]
}

guard let command = args.first, args.count >= 2 else {
    fputs("""
    Usage:
      disdeluxe --mcp-server
      disdeluxe inventory <path> [--base 0x30000]
      disdeluxe disasm <path> [--base 0x30000] [--entry 0x30040] [--start 0x30040] [--end 0x30080] [--project p.disdeluxe] [--cnf p.cnf]
      disdeluxe verify <path> [--base 0x30000] [--entry 0x30040] [--project p.disdeluxe] [--cnf p.cnf] [--vasm /usr/local/bin/vasmm68k_mot]
      disdeluxe anchors <path> [--base 0x30000] [--entry 0x30040] [--category <name>]
      disdeluxe hwscan <path> [--base 0x30000] [--entry 0x30040] [--pure-ram]
      disdeluxe copper <path> [--base 0x30000] [--entry 0x30040] [--addr 0x3013a]
      disdeluxe ramdiff <baseline> <compare> [--base 0x0] [--project p.disdeluxe]
      disdeluxe handoff <playground|ripdeluxe> <path> --out <dir> [--base 0x30000] [--entry 0x30040] [--addr 0x30040] [--len 4096]
    \n
    """, stderr)
    exit(1)
}

let targetPath = args[1]
let baseAddr = flagValue("--base").flatMap(BinaryRead.parseHexOrDecimal) ?? 0x0003_0000
let entryAddr = flagValue("--entry").flatMap(BinaryRead.parseHexOrDecimal)
let projectPath = flagValue("--project")
let cnfPath = flagValue("--cnf")

do {
    var project: DisDeluxeProject?
    if let projectPath {
        project = try DisDeluxeProject.load(from: URL(fileURLWithPath: projectPath))
    }
    let image = try TargetLoader.load(
        url: URL(fileURLWithPath: targetPath),
        rawBaseAddress: baseAddr,
        rawEntryPoints: entryAddr.map { [$0] } ?? project?.entryPoints
    )
    var resolved = project ?? DisDeluxeProject.makeDefault(for: image)
    if let entryAddr, !resolved.entryPoints.contains(entryAddr) {
        resolved.entryPoints.append(entryAddr)
    }
    if let cnfPath {
        let text = try String(contentsOfFile: cnfPath, encoding: .utf8)
        IRAConfigCodec.parse(text, into: &resolved)
    }

    switch command {
    case "inventory":
        print("\(image.fileName) [\(image.kind.displayName)] \(image.rawBytes.count) B sha256=\(image.sha256)")
        for sig in image.signatures {
            let loc = sig.address.map { BinaryRead.formatHex($0) } ?? "off \(sig.fileOffset)"
            print("  signature @ \(loc): \(sig.kind.displayName) — \(sig.detail)")
        }
        if let adf = image.adfInfo {
            print("  ADF: \(adf.filesystemKind.displayName), boot=\(adf.bootblock.magicString) checksumValid=\(adf.bootblock.isChecksumValid), files=\(adf.files.count)")
            for run in adf.mirroredRuns {
                print("  mirror: \(run.description)")
            }
        }
        if let hunk = image.hunkInfo {
            print("  HUNK: \(hunk.segmentCount) segments, \(hunk.relocations.count) relocs, \(hunk.symbols.count) symbols")
        }
        if let bp = image.bpState {
            print("  bpstate: PC=\(BinaryRead.formatHex(bp.pc)) SR=$\(String(format: "%04X", bp.sr)) chip=\(bp.chipRAMSize) B")
        }

    case "disasm":
        let listing = FlowAnalyzer.analyze(image: image, project: resolved)
        let start = flagValue("--start").flatMap(BinaryRead.parseHexOrDecimal) ?? image.baseAddress
        let end = flagValue("--end").flatMap(BinaryRead.parseHexOrDecimal) ?? min(image.endAddress, start &+ 0x100)
        for row in listing.rows where row.address >= start && row.address < end {
            let addrStr = BinaryRead.formatHex(row.address)
            switch row.kind {
            case .banner(let b):
                print("; \(b)")
            case .label(let l):
                print("\(l):")
            case .instruction(let op, let operands, let hw, _):
                let hwStr = hw.map { " ; \($0)" } ?? ""
                print("\(addrStr)  \(op) \(operands)\(hwStr)")
            case .dataLine(let dir, let vals, _):
                print("\(addrStr)  \(dir) \(vals)")
            case .textLine(let t):
                print("\(addrStr)  dc.b \"\(t)\"")
            case .copperLine(let m, let d, _):
                print("\(addrStr)  \(m) \(d)")
            }
        }

    case "verify":
        let vasmPath = flagValue("--vasm") ?? RoundTripVerifier.defaultVasmPath
        let listing = FlowAnalyzer.analyze(image: image, project: resolved)
        let result = RoundTripVerifier.verify(image: image, project: resolved, listing: listing, vasmPath: vasmPath)
        print("matched=\(result.matched) bytes=\(result.originalByteCount)/\(result.reassembledByteCount) sha256=\(result.reassembledSHA256) duration=\(result.durationMs)ms")
        if !result.matched {
            if !result.vasmOutput.isEmpty { print(result.vasmOutput) }
            for m in result.mismatches.prefix(10) {
                let act = m.actual.map { String(format: "%02x", $0) } ?? "EOF"
                print("  mismatch @ \(BinaryRead.formatHex(m.address)) (off \(m.offset)): exp \(String(format: "%02x", m.expected)) != act \(act) line \(m.sourceLine ?? 0): \(m.sourceText ?? "")")
            }
            exit(2)
        }

    case "anchors":
        let listing = FlowAnalyzer.analyze(image: image, project: resolved)
        let anchors = SemanticAnchorScanner.scan(image: image, project: resolved, listing: listing)
        let catFilter = flagValue("--category")?.lowercased()
        for a in anchors {
            if let catFilter, !a.category.rawValue.lowercased().contains(catFilter) { continue }
            print("\(BinaryRead.formatHex(a.address))  [\(a.category.rawValue)]  \(a.registerName)  \(a.instructionText)")
        }

    case "hwscan":
        let listing = FlowAnalyzer.analyze(image: image, project: resolved)
        let report = HWScanAnalyzer.analyze(listing: listing, project: resolved)
        let pureOnly = args.contains("--pure-ram")
        print("subroutines=\(report.entries.count) pure_ram=\(report.pureRAMCount) hw=\(report.hardwareTouchingCount) unresolved_indirect=\(report.unresolvedIndirectCount)")
        for entry in report.entries {
            if pureOnly && !entry.isPureRAM { continue }
            let tags = entry.isPureRAM ? "Pure RAM" : entry.transitiveTags.map(\.rawValue).joined(separator: ", ")
            let ind = entry.unresolvedIndirects.isEmpty ? "" : " [unresolved: \(entry.unresolvedIndirects.count)]"
            print("  \(BinaryRead.formatHex(entry.address))  \(entry.name)  (\(entry.instructionCount) ins)  [\(tags)]\(ind)")
        }

    case "copper":
        let reports: [CopperListReport]
        if let addr = flagValue("--addr").flatMap(BinaryRead.parseHexOrDecimal) {
            reports = CopperAnalyzer.analyze(at: addr, in: image).map { [$0] } ?? []
        } else {
            let listing = FlowAnalyzer.analyze(image: image, project: resolved)
            reports = CopperAnalyzer.analyzeAll(image: image, project: resolved, listing: listing)
        }
        print("copper_lists=\(reports.count)")
        for rep in reports {
            print("== \(rep.sourceLabel) (\(rep.instructions.count) ins, palette=\(rep.palette.count), end=\(rep.terminatedByEnd)) ==")
            for row in rep.instructions.prefix(64) {
                print("  \(BinaryRead.formatHex(row.address))  \(row.mnemonic)  \(row.detail)")
            }
        }

    case "ramdiff":
        guard args.count >= 3 else {
            fputs("Usage: disdeluxe ramdiff <baseline> <compare> [--base 0x0] [--project p.disdeluxe]\n", stderr)
            exit(1)
        }
        let bURL = URL(fileURLWithPath: args[1])
        let cURL = URL(fileURLWithPath: args[2])
        let bBytes = try RAMDiffEngine.loadRAMBytes(from: bURL)
        let cBytes = try RAMDiffEngine.loadRAMBytes(from: cURL)
        let diffBase = flagValue("--base").flatMap(BinaryRead.parseHexOrDecimal) ?? 0
        let report = RAMDiffEngine.diff(
            baseline: bBytes,
            compare: cBytes,
            baseAddress: diffBase,
            baselineName: bURL.lastPathComponent,
            compareName: cURL.lastPathComponent
        )
        print("compared=\(report.comparedByteCount) changed=\(report.changedByteCount) runs=\(report.runs.count)")
        for run in report.runs.prefix(20) {
            let bHex = run.beforeBytes.prefix(8).map { String(format: "%02x", $0) }.joined()
            let aHex = run.afterBytes.prefix(8).map { String(format: "%02x", $0) }.joined()
            print("  \(BinaryRead.formatHex(run.address)) (+\(run.length) B): \(bHex) -> \(aHex)")
        }

    case "handoff":
        guard args.count >= 3, let outPath = flagValue("--out") else {
            fputs("Usage: disdeluxe handoff <playground|ripdeluxe> <path> --out <dir> [--base 0x30000] [--entry 0x30040] [--addr 0x30040] [--len 4096]\n", stderr)
            exit(1)
        }
        let dest = args[1].lowercased()
        let srcURL = URL(fileURLWithPath: args[2])
        let srcImage = try TargetLoader.load(
            url: srcURL,
            rawBaseAddress: baseAddr,
            rawEntryPoints: entryAddr.map { [$0] }
        )
        var srcProject = DisDeluxeProject.makeDefault(for: srcImage)
        if let entryAddr, !srcProject.entryPoints.contains(entryAddr) {
            srcProject.entryPoints.append(entryAddr)
        }
        let srcListing = FlowAnalyzer.analyze(image: srcImage, project: srcProject)
        let outURL = URL(fileURLWithPath: outPath, isDirectory: true)
        try FileManager.default.createDirectory(at: outURL, withIntermediateDirectories: true)

        if dest == "playground" || dest == "amiga_playground" {
            let subAddr = flagValue("--addr").flatMap(BinaryRead.parseHexOrDecimal)
            let asm = SuiteHandoffExporter.exportForAmigaPlayground(
                image: srcImage,
                project: srcProject,
                listing: srcListing,
                subroutineAddress: subAddr
            )
            let fileURL = outURL.appendingPathComponent("export.s")
            try asm.write(to: fileURL, atomically: true, encoding: .utf8)
            print("exported=\(fileURL.path) bytes=\(asm.utf8.count)")
        } else if dest == "ripdeluxe" {
            let sliceAddr = flagValue("--addr").flatMap(BinaryRead.parseHexOrDecimal) ?? srcImage.baseAddress
            let sliceLen = flagValue("--len").flatMap { Int($0) } ?? min(srcImage.rawBytes.count, 4096)
            let copper = CopperAnalyzer.analyzeAll(image: srcImage, project: srcProject, listing: srcListing)
            let res = try SuiteHandoffExporter.exportForRipDeluxe(
                image: srcImage,
                address: sliceAddr,
                length: sliceLen,
                name: String(format: "slice_%06x", sliceAddr),
                outputDirectory: outURL,
                copperLists: copper
            )
            print("binary=\(res.binaryURL.path) manifest=\(res.manifestURL.path)")
        } else {
            fputs("Unknown handoff destination: \(dest)\n", stderr)
            exit(1)
        }

    default:
        fputs("Unknown command: \(command)\n", stderr)
        exit(1)
    }
} catch {
    fputs("Error: \(error.localizedDescription)\n", stderr)
    exit(1)
}
