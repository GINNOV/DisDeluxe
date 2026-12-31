import Foundation

public final class DisDeluxeMCPServer: Sendable {
    public static let serverName = "disdeluxe"
    public static let protocolVersion = "2024-11-05"

    public static var serverExecutablePath: String {
        if let bundlePath = Bundle.main.executablePath,
           bundlePath.contains(".app/Contents/MacOS/") {
            return bundlePath
        }
        return "/Applications/DisDeluxe.app/Contents/MacOS/DisDeluxe"
    }

    public static func standardMCPConfigJSON() -> String {
        let escaped = serverExecutablePath
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return """
        {
          "mcpServers": {
            "\(serverName)": {
              "command": "\(escaped)",
              "args": ["--mcp-server"]
            }
          }
        }
        """
    }

    public static func codexCLICommand() -> String {
        "codex mcp add \(serverName) -- \"\(serverExecutablePath)\" --mcp-server"
    }

    public static let toolSummaries: [(name: String, summary: String)] = [
        ("inventory_input", "Inspect .adf, AmigaDOS HUNK, raw binary, or AREK bpstate folder"),
        ("disassemble_range", "Disassemble a target range with optional .disdeluxe or .cnf overlay"),
        ("reclassify_region", "Non-destructively reclassify an address range in a .disdeluxe project"),
        ("set_label", "Set or remove a label at an address in a .disdeluxe project"),
        ("set_comment", "Set or remove a comment or banner at an address in a .disdeluxe project"),
        ("verify_roundtrip", "Emit asm, run vasmm68k_mot -no-opt, and report byte-exact match or diffs"),
        ("import_ira_config", "Import an IRA .cnf file into a .disdeluxe project"),
        ("export_ira_config", "Export a .disdeluxe project to IRA .cnf format"),
        ("search_anchors", "Find semantic anchors (VPOSR, VHPOSR, AUDx, COPxLC, CLXDAT, disk, LVOs)"),
        ("hwscan_summary", "Classify every subroutine by direct and transitive hardware boundaries"),
        ("xrefs", "Return incoming/outgoing cross-references and subroutine summary for an address"),
        ("resolve_indirect", "Attach indirect call/jump targets or a jump table definition to a project"),
        ("disassemble_copper", "Disassemble Copper list(s) with RGB12 palette and bitplane summary"),
        ("vamiga_run_probe", "Run RetroShell commands against a live vAmiga RPC server"),
        ("ram_diff", "Diff two RAM dumps or snapshots and correlate changes with code xrefs"),
        ("export_handoff", "Export assembly for AmigaPlayground or slice+manifest for RipDeluxe")
    ]

    public init() {}

    public static func runStdio() -> Never {
        let server = DisDeluxeMCPServer()
        let stdout = FileHandle.standardOutput

        while let line = readLine(strippingNewline: true) {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { continue }
            if let response = server.handleRequestLine(trimmed),
               let data = (response + "\n").data(using: .utf8) {
                stdout.write(data)
                fflush(Darwin.stdout)
            }
        }
        exit(0)
    }

    public func handleRequestLine(_ line: String) -> String? {
        guard let data = line.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return makeErrorResponse(id: nil, code: -32700, message: "Parse error")
        }

        let id = json["id"]
        guard let method = json["method"] as? String else {
            return makeErrorResponse(id: id, code: -32600, message: "Invalid Request: missing method")
        }
        let params = json["params"] as? [String: Any] ?? [:]

        if method.hasPrefix("notifications/") || id == nil {
            return nil
        }

        switch method {
        case "initialize":
            let requested = params["protocolVersion"] as? String
            let negotiated = (requested == "2025-03-26" || requested == "2024-11-05") ? requested! : Self.protocolVersion
            let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.0.0"
            return makeResultResponse(id: id, result: [
                "protocolVersion": negotiated,
                "capabilities": ["tools": [:]],
                "serverInfo": ["name": Self.serverName, "version": version]
            ])
        case "ping":
            return makeResultResponse(id: id, result: [:])
        case "tools/list":
            return makeResultResponse(id: id, result: ["tools": toolDefinitions()])
        case "tools/call":
            guard let name = params["name"] as? String else {
                return makeErrorResponse(id: id, code: -32602, message: "Invalid params: missing tool name")
            }
            let args = params["arguments"] as? [String: Any] ?? [:]
            return makeResultResponse(id: id, result: executeTool(name: name, arguments: args))
        default:
            return makeErrorResponse(id: id, code: -32601, message: "Method not found: \(method)")
        }
    }

    // MARK: - Tool Dispatch

    private func executeTool(name: String, arguments: [String: Any]) -> [String: Any] {
        do {
            let payload: Any
            switch name {
            case "inventory_input": payload = try handleInventoryInput(arguments)
            case "disassemble_range": payload = try handleDisassembleRange(arguments)
            case "reclassify_region": payload = try handleReclassifyRegion(arguments)
            case "set_label": payload = try handleSetLabel(arguments)
            case "set_comment": payload = try handleSetComment(arguments)
            case "verify_roundtrip": payload = try handleVerifyRoundTrip(arguments)
            case "import_ira_config": payload = try handleImportIRAConfig(arguments)
            case "export_ira_config": payload = try handleExportIRAConfig(arguments)
            case "search_anchors": payload = try handleSearchAnchors(arguments)
            case "hwscan_summary": payload = try handleHWScanSummary(arguments)
            case "xrefs": payload = try handleXRefs(arguments)
            case "resolve_indirect": payload = try handleResolveIndirect(arguments)
            case "disassemble_copper": payload = try handleDisassembleCopper(arguments)
            case "vamiga_run_probe": payload = try handleVAmigaRunProbe(arguments)
            case "ram_diff": payload = try handleRAMDiff(arguments)
            case "export_handoff": payload = try handleExportHandoff(arguments)
            default:
                return toolError("Unknown tool: \(name)")
            }
            return toolSuccess(payload)
        } catch {
            return toolError(error.localizedDescription)
        }
    }

    private func handleInventoryInput(_ args: [String: Any]) throws -> [String: Any] {
        let path = try requiredString(args, "path")
        let base = parseOptionalAddr(args["base_address"]) ?? 0x0003_0000
        let image = try TargetLoader.load(url: URL(fileURLWithPath: path), rawBaseAddress: base)

        var dict: [String: Any] = [
            "file_name": image.fileName,
            "kind": image.kind.rawValue,
            "sha256": image.sha256,
            "byte_count": image.rawBytes.count,
            "base_address": BinaryRead.formatHex(image.baseAddress),
            "default_entry_points": image.defaultEntryPoints.map { BinaryRead.formatHex($0) },
            "segments": image.segments.map { seg in
                [
                    "id": seg.id,
                    "name": seg.name,
                    "kind": seg.kind.rawValue,
                    "base_address": BinaryRead.formatHex(seg.baseAddress),
                    "file_offset": seg.fileOffset,
                    "byte_count": seg.byteCount,
                    "bss_size": seg.bssSize
                ]
            },
            "signatures": image.signatures.map { sig in
                [
                    "kind": sig.kind.displayName,
                    "file_offset": sig.fileOffset,
                    "address": sig.address.map { BinaryRead.formatHex($0) } as Any,
                    "detail": sig.detail
                ]
            }
        ]

        if let adf = image.adfInfo {
            dict["adf"] = [
                "high_density": adf.isHighDensity,
                "filesystem": adf.filesystemKind.rawValue,
                "volume_name": adf.volumeName as Any,
                "bootblock_magic": adf.bootblock.magicString,
                "bootblock_checksum_valid": adf.bootblock.isChecksumValid,
                "bootblock_has_code": adf.bootblock.hasBootCode,
                "file_count": adf.files.count,
                "files": adf.files.prefix(100).map { ["path": $0.path, "size": $0.byteSize, "is_dir": $0.isDirectory] },
                "mirrored_runs": adf.mirroredRuns.map { $0.description }
            ]
        }

        if let hunk = image.hunkInfo {
            dict["hunk"] = [
                "segment_count": hunk.segmentCount,
                "relocation_count": hunk.relocations.count,
                "symbol_count": hunk.symbols.count,
                "resident_libraries": hunk.residentLibraries
            ]
        }

        if let bp = image.bpState {
            dict["bpstate"] = [
                "pc": BinaryRead.formatHex(bp.pc),
                "sr": String(format: "$%04X", bp.sr),
                "chip_ram_bytes": bp.chipRAMSize,
                "custom_register_count": bp.customRegisters.count,
                "d_regs": bp.dataRegisters.map { String(format: "$%08X", $0) },
                "a_regs": bp.addressRegisters.map { String(format: "$%08X", $0) }
            ]
        }

        return dict
    }

    private func handleDisassembleRange(_ args: [String: Any]) throws -> [String: Any] {
        let (image, project) = try loadImageAndProject(args)
        let listing = FlowAnalyzer.analyze(image: image, project: project)
        let start = parseOptionalAddr(args["start"]) ?? image.baseAddress
        let end = parseOptionalAddr(args["end"]) ?? min(image.endAddress, start &+ 0x100)
        let limit = max(1, min(2000, (args["max_rows"] as? Int) ?? 400))

        var outputRows: [[String: Any]] = []
        for row in listing.rows where row.address >= start && row.address < end {
            var entry: [String: Any] = [
                "address": BinaryRead.formatHex(row.address),
                "bytes": row.bytes.map { String(format: "%02x", $0) }.joined()
            ]
            if let comment = row.comment { entry["comment"] = comment }
            if !row.hardwareTags.isEmpty { entry["hw_tags"] = row.hardwareTags.map(\.rawValue) }
            if row.hasUnresolvedIndirect { entry["unresolved_indirect"] = true }

            switch row.kind {
            case .banner(let b):
                entry["kind"] = "banner"
                entry["text"] = b
            case .label(let l):
                entry["kind"] = "label"
                entry["label"] = l
            case .instruction(let op, let operands, let hwNote, let isCanonical):
                entry["kind"] = "instruction"
                entry["text"] = operands.isEmpty ? op : "\(op) \(operands)"
                entry["canonical"] = isCanonical
                if let hwNote { entry["hw_note"] = hwNote }
            case .dataLine(let dir, let vals, let ascii):
                entry["kind"] = "data"
                entry["text"] = "\(dir) \(vals)"
                entry["ascii"] = ascii
            case .textLine(let t):
                entry["kind"] = "text"
                entry["text"] = t
            case .copperLine(let m, let d, let rgb):
                entry["kind"] = "copper"
                entry["text"] = "\(m) \(d)"
                if let rgb { entry["rgb12"] = String(format: "$%03X", rgb) }
            }
            outputRows.append(entry)
            if outputRows.count >= limit { break }
        }

        return [
            "target": image.fileName,
            "start": BinaryRead.formatHex(start),
            "end": BinaryRead.formatHex(end),
            "row_count": outputRows.count,
            "issue_count": listing.issues.count,
            "subroutine_count": listing.subroutines.count,
            "rows": outputRows
        ]
    }

    private func handleReclassifyRegion(_ args: [String: Any]) throws -> [String: Any] {
        let projectPath = try requiredString(args, "project_path")
        let projectURL = URL(fileURLWithPath: projectPath)
        var project = try DisDeluxeProject.load(from: projectURL)

        let start = try requiredAddr(args, "start")
        let end = try requiredAddr(args, "end")
        guard end > start else {
            throw TargetLoaderError.corruptedData("end must be greater than start.")
        }
        let kindRaw = try requiredString(args, "kind")
        guard let kind = parseRegionKind(kindRaw) else {
            throw TargetLoaderError.unsupportedFormat("Unknown region kind: \(kindRaw)")
        }
        let note = args["note"] as? String

        let labelsBefore = project.labels.count
        let commentsBefore = project.comments.count
        project.reclassify(range: start..<end, to: kind, note: note)
        try project.save(to: projectURL)

        var orphanedIssues: [[String: Any]] = []
        if let targetPath = args["path"] as? String {
            let image = try TargetLoader.load(url: URL(fileURLWithPath: targetPath), rawBaseAddress: project.baseAddress, rawEntryPoints: project.entryPoints)
            let listing = FlowAnalyzer.analyze(image: image, project: project)
            orphanedIssues = listing.issues
                .filter { $0.kind == .orphanedLabel || $0.kind == .orphanedComment }
                .map { ["address": BinaryRead.formatHex($0.address), "kind": $0.kind.rawValue, "message": $0.message] }
        }

        return [
            "project_path": projectPath,
            "start": BinaryRead.formatHex(start),
            "end": BinaryRead.formatHex(end),
            "kind": kind.rawValue,
            "labels_preserved": labelsBefore == project.labels.count,
            "comments_preserved": commentsBefore == project.comments.count,
            "label_count": project.labels.count,
            "comment_count": project.comments.count,
            "orphaned_issues": orphanedIssues
        ]
    }

    private func handleSetLabel(_ args: [String: Any]) throws -> [String: Any] {
        let projectPath = try requiredString(args, "project_path")
        let projectURL = URL(fileURLWithPath: projectPath)
        var project = try DisDeluxeProject.load(from: projectURL)
        let address = try requiredAddr(args, "address")
        let label = args["label"] as? String
        project.setLabel(label, at: address)
        try project.save(to: projectURL)
        return [
            "address": BinaryRead.formatHex(address),
            "label": project.labels[address] as Any,
            "label_count": project.labels.count
        ]
    }

    private func handleSetComment(_ args: [String: Any]) throws -> [String: Any] {
        let projectPath = try requiredString(args, "project_path")
        let projectURL = URL(fileURLWithPath: projectPath)
        var project = try DisDeluxeProject.load(from: projectURL)
        let address = try requiredAddr(args, "address")
        let isBanner = (args["is_banner"] as? Bool) ?? false
        let text = args["comment"] as? String
        if isBanner {
            project.setBanner(text, at: address)
        } else {
            project.setComment(text, at: address)
        }
        try project.save(to: projectURL)
        return [
            "address": BinaryRead.formatHex(address),
            "is_banner": isBanner,
            "text": (isBanner ? project.banners[address] : project.comments[address]) as Any
        ]
    }

    private func handleVerifyRoundTrip(_ args: [String: Any]) throws -> [String: Any] {
        let (image, project) = try loadImageAndProject(args)
        let vasmPath = (args["vasm_path"] as? String) ?? RoundTripVerifier.defaultVasmPath
        let listing = FlowAnalyzer.analyze(image: image, project: project)
        let result = RoundTripVerifier.verify(image: image, project: project, listing: listing, vasmPath: vasmPath)
        return [
            "matched": result.matched,
            "original_bytes": result.originalByteCount,
            "reassembled_bytes": result.reassembledByteCount,
            "original_sha256": result.originalSHA256,
            "reassembled_sha256": result.reassembledSHA256,
            "mismatch_count": result.mismatchCount,
            "vasm_exit_code": result.vasmExitCode,
            "vasm_output": result.vasmOutput,
            "duration_ms": result.durationMs,
            "mismatches": result.mismatches.map { m in
                [
                    "offset": m.offset,
                    "address": BinaryRead.formatHex(m.address),
                    "expected": String(format: "%02x", m.expected),
                    "actual": m.actual.map { String(format: "%02x", $0) } as Any,
                    "source_line": m.sourceLine as Any,
                    "source_text": m.sourceText as Any
                ]
            }
        ]
    }

    private func handleImportIRAConfig(_ args: [String: Any]) throws -> [String: Any] {
        let cnfPath = try requiredString(args, "cnf_path")
        let projectPath = try requiredString(args, "project_path")
        let targetPath = args["path"] as? String
        let text = try String(contentsOfFile: cnfPath, encoding: .utf8)

        var project: DisDeluxeProject
        if let targetPath {
            let base = parseOptionalAddr(args["base_address"]) ?? 0x0003_0000
            let image = try TargetLoader.load(url: URL(fileURLWithPath: targetPath), rawBaseAddress: base)
            project = DisDeluxeProject.makeDefault(for: image)
        } else if FileManager.default.fileExists(atPath: projectPath) {
            project = try DisDeluxeProject.load(from: URL(fileURLWithPath: projectPath))
        } else {
            project = DisDeluxeProject(
                targetFileName: URL(fileURLWithPath: cnfPath).lastPathComponent,
                targetSHA256: "",
                targetKind: .raw,
                baseAddress: 0x0003_0000,
                entryPoints: []
            )
        }

        IRAConfigCodec.parse(text, into: &project)
        try project.save(to: URL(fileURLWithPath: projectPath))

        return [
            "project_path": projectPath,
            "base_address": BinaryRead.formatHex(project.baseAddress),
            "entry_points": project.entryPoints.map { BinaryRead.formatHex($0) },
            "region_count": project.regions.count,
            "label_count": project.labels.count,
            "comment_count": project.comments.count,
            "jump_table_count": project.jumpTables.count
        ]
    }

    private func handleExportIRAConfig(_ args: [String: Any]) throws -> [String: Any] {
        let projectPath = try requiredString(args, "project_path")
        let project = try DisDeluxeProject.load(from: URL(fileURLWithPath: projectPath))
        let cnfText = IRAConfigCodec.emit(project)
        if let outPath = args["output_path"] as? String {
            try cnfText.write(toFile: outPath, atomically: true, encoding: .utf8)
            return ["output_path": outPath, "byte_count": cnfText.utf8.count]
        }
        return ["cnf": cnfText]
    }

    private func handleSearchAnchors(_ args: [String: Any]) throws -> [String: Any] {
        let (image, project) = try loadImageAndProject(args)
        let listing = FlowAnalyzer.analyze(image: image, project: project)
        let allAnchors = SemanticAnchorScanner.scan(image: image, project: project, listing: listing)

        let categoryFilter = (args["category"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filtered = allAnchors.filter { anchor in
            guard let categoryFilter, !categoryFilter.isEmpty else { return true }
            return anchor.category.rawValue.lowercased().contains(categoryFilter)
                || String(describing: anchor.category).lowercased() == categoryFilter
        }

        var counts: [String: Int] = [:]
        for a in allAnchors {
            counts[a.category.rawValue, default: 0] += 1
        }

        return [
            "target": image.fileName,
            "total_anchors": allAnchors.count,
            "returned": filtered.count,
            "counts_by_category": counts,
            "anchors": filtered.map { a in
                [
                    "address": BinaryRead.formatHex(a.address),
                    "subroutine": a.subroutineAddress.map { BinaryRead.formatHex($0) } as Any,
                    "category": a.category.rawValue,
                    "register": a.registerName,
                    "detail": a.detail,
                    "instruction": a.instructionText
                ]
            }
        ]
    }

    private func handleHWScanSummary(_ args: [String: Any]) throws -> [String: Any] {
        let (image, project) = try loadImageAndProject(args)
        let listing = FlowAnalyzer.analyze(image: image, project: project)
        let report = HWScanAnalyzer.analyze(listing: listing, project: project)

        let pureRAMOnly = (args["pure_ram_only"] as? Bool) ?? false
        let tagFilter = (args["tag"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        let filtered = report.entries.filter { entry in
            if pureRAMOnly && !entry.isPureRAM { return false }
            if let tagFilter, !tagFilter.isEmpty {
                let matches = entry.transitiveTags.contains { $0.rawValue.lowercased().contains(tagFilter) }
                    || (tagFilter.contains("pure") && entry.isPureRAM)
                if !matches { return false }
            }
            return true
        }

        var tagCounts: [String: Int] = [:]
        for (k, v) in report.countsByTag {
            tagCounts[k.rawValue] = v
        }

        return [
            "target": image.fileName,
            "subroutine_count": report.entries.count,
            "pure_ram_count": report.pureRAMCount,
            "hardware_touching_count": report.hardwareTouchingCount,
            "unresolved_indirect_count": report.unresolvedIndirectCount,
            "counts_by_tag": tagCounts,
            "returned": filtered.count,
            "subroutines": filtered.map { entry in
                [
                    "address": BinaryRead.formatHex(entry.address),
                    "name": entry.name,
                    "end_address": BinaryRead.formatHex(entry.endAddress),
                    "instruction_count": entry.instructionCount,
                    "direct_tags": entry.directTags.map(\.rawValue),
                    "transitive_tags": entry.transitiveTags.map(\.rawValue),
                    "is_pure_ram": entry.isPureRAM,
                    "callers": entry.callers.map { BinaryRead.formatHex($0) },
                    "callees": entry.callees.map { BinaryRead.formatHex($0) },
                    "unresolved_indirects": entry.unresolvedIndirects.map { BinaryRead.formatHex($0) }
                ]
            }
        ]
    }

    private func handleXRefs(_ args: [String: Any]) throws -> [String: Any] {
        let (image, project) = try loadImageAndProject(args)
        let address = try requiredAddr(args, "address")
        let listing = FlowAnalyzer.analyze(image: image, project: project)
        let report = HWScanAnalyzer.analyze(listing: listing, project: project)

        let incoming = (listing.xrefsTo[address] ?? []).map {
            ["from": BinaryRead.formatHex($0.from), "to": BinaryRead.formatHex($0.to), "kind": $0.kind.rawValue]
        }
        let outgoing = (listing.xrefsFrom[address] ?? []).map {
            ["from": BinaryRead.formatHex($0.from), "to": BinaryRead.formatHex($0.to), "kind": $0.kind.rawValue]
        }

        var result: [String: Any] = [
            "address": BinaryRead.formatHex(address),
            "label": listing.resolvedLabel(at: address, project: project) as Any,
            "incoming": incoming,
            "outgoing": outgoing
        ]
        if let sub = report.entries.first(where: { $0.address == address }) {
            result["subroutine"] = [
                "name": sub.name,
                "instruction_count": sub.instructionCount,
                "direct_tags": sub.directTags.map(\.rawValue),
                "transitive_tags": sub.transitiveTags.map(\.rawValue),
                "is_pure_ram": sub.isPureRAM,
                "callers": sub.callers.map { BinaryRead.formatHex($0) },
                "callees": sub.callees.map { BinaryRead.formatHex($0) },
                "unresolved_indirects": sub.unresolvedIndirects.map { BinaryRead.formatHex($0) }
            ]
        }
        return result
    }

    private func handleResolveIndirect(_ args: [String: Any]) throws -> [String: Any] {
        let projectPath = try requiredString(args, "project_path")
        let projectURL = URL(fileURLWithPath: projectPath)
        var project = try DisDeluxeProject.load(from: projectURL)
        let callAddr = try requiredAddr(args, "call_address")

        var addedTargets: [UInt32] = []
        if let rawTargets = args["targets"] as? [Any] {
            for item in rawTargets {
                if let addr = parseOptionalAddr(item) {
                    addedTargets.append(addr)
                }
            }
            if !addedTargets.isEmpty {
                project.addIndirectTargets(addedTargets, at: callAddr)
            }
        }

        if let jtDict = args["jump_table"] as? [String: Any],
           let tableAddr = parseOptionalAddr(jtDict["table_address"]),
           let baseAddr = parseOptionalAddr(jtDict["base_address"]),
           let count = jtDict["count"] as? Int, count > 0 {
            let entrySizeRaw = (jtDict["entry_size"] as? String)?.lowercased() ?? "word"
            let entrySize: JumpTableEntrySize = entrySizeRaw == "byte" ? .byte : (entrySizeRaw == "long" ? .long : .word)
            project.jumpTables.removeAll { $0.tableAddress == tableAddr }
            project.jumpTables.append(JumpTableDef(
                tableAddress: tableAddr,
                baseAddress: baseAddr,
                entrySize: entrySize,
                count: count
            ))
            let end = tableAddr &+ UInt32(count * entrySize.byteCount)
            project.reclassify(range: tableAddr..<end, to: .jumpTable)
        }

        try project.save(to: projectURL)

        var response: [String: Any] = [
            "project_path": projectPath,
            "call_address": BinaryRead.formatHex(callAddr),
            "targets": (project.indirectTargets[callAddr] ?? []).map { BinaryRead.formatHex($0) }
        ]

        if let targetPath = args["path"] as? String {
            let image = try TargetLoader.load(
                url: URL(fileURLWithPath: targetPath),
                rawBaseAddress: project.baseAddress,
                rawEntryPoints: project.entryPoints
            )
            let listing = FlowAnalyzer.analyze(image: image, project: project)
            let hw = HWScanAnalyzer.analyze(listing: listing, project: project)
            response["subroutine_count"] = listing.subroutines.count
            response["instruction_count"] = listing.instructions.count
            response["remaining_unresolved_indirects"] = hw.unresolvedIndirectCount
        }
        return response
    }

    private func handleDisassembleCopper(_ args: [String: Any]) throws -> [String: Any] {
        let (image, project) = try loadImageAndProject(args)
        let maxInst = max(1, min(2048, (args["max_instructions"] as? Int) ?? 512))

        let reports: [CopperListReport]
        if let explicitAddr = parseOptionalAddr(args["address"]) {
            if let rep = CopperAnalyzer.analyze(at: explicitAddr, in: image, maxInstructions: maxInst) {
                reports = [rep]
            } else {
                throw TargetLoaderError.corruptedData("Cannot decode Copper list at \(BinaryRead.formatHex(explicitAddr)).")
            }
        } else {
            let listing = FlowAnalyzer.analyze(image: image, project: project)
            reports = CopperAnalyzer.analyzeAll(image: image, project: project, listing: listing)
        }

        return [
            "target": image.fileName,
            "copper_list_count": reports.count,
            "copper_lists": reports.map { rep in
                [
                    "start_address": BinaryRead.formatHex(rep.startAddress),
                    "end_address": BinaryRead.formatHex(rep.endAddress),
                    "label": rep.sourceLabel,
                    "move_count": rep.moveCount,
                    "wait_count": rep.waitCount,
                    "terminated_by_end": rep.terminatedByEnd,
                    "bitplane_depth": rep.bitplaneDepth as Any,
                    "hires": rep.isHires,
                    "interlaced": rep.isInterlaced,
                    "ham": rep.isHAM,
                    "diwstrt": rep.diwstrt.map { String(format: "$%04X", $0) } as Any,
                    "diwstop": rep.diwstop.map { String(format: "$%04X", $0) } as Any,
                    "ddfstrt": rep.ddfstrt.map { String(format: "$%04X", $0) } as Any,
                    "ddfstop": rep.ddfstop.map { String(format: "$%04X", $0) } as Any,
                    "palette": rep.palette.map {
                        ["index": $0.index, "rgb12": String(format: "$%03X", $0.rgb12), "address": BinaryRead.formatHex($0.address)]
                    },
                    "bitplanes": rep.bitplanes.map {
                        ["plane": $0.plane, "address": $0.combinedAddress.map { BinaryRead.formatHex($0) } as Any]
                    },
                    "instructions": rep.instructions.map { row in
                        [
                            "address": BinaryRead.formatHex(row.address),
                            "words": String(format: "%04x %04x", row.word1, row.word2),
                            "mnemonic": row.mnemonic,
                            "register": row.registerName as Any,
                            "detail": row.detail,
                            "rgb12": row.colorRGB12.map { String(format: "$%03X", $0) } as Any
                        ]
                    }
                ]
            }
        ]
    }

    private func handleVAmigaRunProbe(_ args: [String: Any]) throws -> [String: Any] {
        guard let rawCommands = args["commands"] as? [String], !rawCommands.isEmpty else {
            throw TargetLoaderError.corruptedData("Missing non-empty 'commands' array.")
        }
        let host = (args["host"] as? String) ?? "127.0.0.1"
        let port = (args["port"] as? Int) ?? 8081
        let timeout = (args["timeout_seconds"] as? Double) ?? 3.0
        let client = VAmigaRPCClient(host: host, port: port, timeoutSeconds: timeout)
        let result = VAmigaProbeRunner.run(commands: rawCommands, client: client)

        var cpuPayload: Any = NSNull()
        if let cpu = result.parsedCPU {
            cpuPayload = [
                "pc": BinaryRead.formatHex(cpu.pc),
                "sr": String(format: "$%04X", cpu.sr),
                "d_regs": cpu.dataRegisters.map { String(format: "$%08X", $0) },
                "a_regs": cpu.addressRegisters.map { String(format: "$%08X", $0) }
            ]
        }

        return [
            "connected": result.connected,
            "host": host,
            "port": port,
            "parsed_cpu": cpuPayload,
            "errors": result.errors,
            "commands": result.commands.map { rec in
                [
                    "command": rec.command,
                    "response": rec.response,
                    "error": rec.error as Any,
                    "duration_ms": rec.durationMs,
                    "timestamp": rec.timestamp
                ]
            }
        ]
    }

    private func handleRAMDiff(_ args: [String: Any]) throws -> [String: Any] {
        let basePath = try requiredString(args, "baseline_path")
        let compPath = try requiredString(args, "compare_path")
        let baseAddr = parseOptionalAddr(args["base_address"]) ?? 0
        let maxRuns = max(1, min(1024, (args["max_runs"] as? Int) ?? 128))

        let baselineURL = URL(fileURLWithPath: basePath)
        let compareURL = URL(fileURLWithPath: compPath)
        let baselineBytes = try RAMDiffEngine.loadRAMBytes(from: baselineURL)
        let compareBytes = try RAMDiffEngine.loadRAMBytes(from: compareURL)

        var project: DisDeluxeProject?
        var listing: DisassemblyListing?
        if let projPath = args["project_path"] as? String {
            project = try DisDeluxeProject.load(from: URL(fileURLWithPath: projPath))
        }
        if let targetPath = args["target_path"] as? String {
            let tBase = project?.baseAddress ?? baseAddr
            let img = try TargetLoader.load(url: URL(fileURLWithPath: targetPath), rawBaseAddress: tBase, rawEntryPoints: project?.entryPoints)
            let proj = project ?? DisDeluxeProject.makeDefault(for: img)
            listing = FlowAnalyzer.analyze(image: img, project: proj)
            project = proj
        }

        let report = RAMDiffEngine.diff(
            baseline: baselineBytes,
            compare: compareBytes,
            baseAddress: baseAddr,
            baselineName: baselineURL.lastPathComponent,
            compareName: compareURL.lastPathComponent,
            project: project,
            listing: listing,
            maxRuns: maxRuns
        )

        return [
            "baseline": report.baselineName,
            "compare": report.compareName,
            "base_address": BinaryRead.formatHex(report.baseAddress),
            "compared_bytes": report.comparedByteCount,
            "changed_bytes": report.changedByteCount,
            "run_count": report.runs.count,
            "runs": report.runs.map { run in
                [
                    "address": BinaryRead.formatHex(run.address),
                    "length": run.length,
                    "before_hex": run.beforeBytes.map { String(format: "%02x", $0) }.joined(),
                    "after_hex": run.afterBytes.map { String(format: "%02x", $0) }.joined(),
                    "label": run.label as Any,
                    "region": run.regionName as Any,
                    "xrefs": run.referencingCodeAddresses.map { BinaryRead.formatHex($0) }
                ]
            }
        ]
    }

    private func handleExportHandoff(_ args: [String: Any]) throws -> [String: Any] {
        let dest = (try requiredString(args, "destination")).lowercased()
        let outDir = URL(fileURLWithPath: try requiredString(args, "output_dir"), isDirectory: true)
        let (image, project) = try loadImageAndProject(args)
        let listing = FlowAnalyzer.analyze(image: image, project: project)

        try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)

        if dest == "amiga_playground" || dest == "playground" {
            let subAddr = parseOptionalAddr(args["subroutine_address"])
            let asm = SuiteHandoffExporter.exportForAmigaPlayground(
                image: image,
                project: project,
                listing: listing,
                subroutineAddress: subAddr
            )
            let baseName = subAddr.map { String(format: "sub_%06x", $0) } ?? (image.fileName as NSString).deletingPathExtension
            let outURL = outDir.appendingPathComponent("\(baseName).s")
            try asm.write(to: outURL, atomically: true, encoding: .utf8)
            return [
                "destination": "amiga_playground",
                "output_path": outURL.path,
                "byte_count": asm.utf8.count
            ]
        } else if dest == "ripdeluxe" || dest == "rip_deluxe" {
            let sliceAddr = parseOptionalAddr(args["slice_address"]) ?? image.baseAddress
            let sliceLen = (args["slice_length"] as? Int) ?? min(image.rawBytes.count, 4096)
            let name = (args["name"] as? String) ?? String(format: "slice_%06x", sliceAddr)
            let copper = CopperAnalyzer.analyzeAll(image: image, project: project, listing: listing)
            let res = try SuiteHandoffExporter.exportForRipDeluxe(
                image: image,
                address: sliceAddr,
                length: sliceLen,
                name: name,
                outputDirectory: outDir,
                copperLists: copper
            )
            return [
                "destination": "ripdeluxe",
                "binary_path": res.binaryURL.path,
                "manifest_path": res.manifestURL.path,
                "suggested_kind": res.manifest.suggestedKind,
                "slice_length": res.manifest.sliceLength
            ]
        } else {
            throw TargetLoaderError.unsupportedFormat("Unknown handoff destination '\(dest)'. Use 'amiga_playground' or 'ripdeluxe'.")
        }
    }

    // MARK: - Helpers

    private func loadImageAndProject(_ args: [String: Any]) throws -> (TargetImage, DisDeluxeProject) {
        let path = try requiredString(args, "path")
        let explicitBase = parseOptionalAddr(args["base_address"])
        let explicitEntry = parseOptionalAddr(args["entry_point"])

        var project: DisDeluxeProject?
        if let projPath = args["project_path"] as? String {
            project = try DisDeluxeProject.load(from: URL(fileURLWithPath: projPath))
        }

        let base = explicitBase ?? project?.baseAddress ?? 0x0003_0000
        let entries = explicitEntry.map { [$0] } ?? project?.entryPoints
        let image = try TargetLoader.load(
            url: URL(fileURLWithPath: path),
            rawBaseAddress: base,
            rawEntryPoints: entries
        )

        var resolvedProject = project ?? DisDeluxeProject.makeDefault(for: image)
        if let explicitEntry, !resolvedProject.entryPoints.contains(explicitEntry) {
            resolvedProject.entryPoints.append(explicitEntry)
        }
        if let cnfPath = args["cnf_path"] as? String {
            let text = try String(contentsOfFile: cnfPath, encoding: .utf8)
            IRAConfigCodec.parse(text, into: &resolvedProject)
        }
        return (image, resolvedProject)
    }

    private func parseRegionKind(_ raw: String) -> RegionKind? {
        switch raw.lowercased() {
        case "code": .code
        case "data", "databyte", "data_byte", "byte": .dataByte
        case "dataword", "data_word", "word": .dataWord
        case "datalong", "data_long", "long": .dataLong
        case "text", "string": .text
        case "jumptable", "jump_table": .jumpTable
        case "copper", "copperlist", "copper_list": .copperList
        case "struct", "structregion", "struct_region": .structRegion
        case "hunk", "embeddedhunk", "embedded_hunk": .embeddedHunk
        default: RegionKind(rawValue: raw)
        }
    }

    private func requiredString(_ args: [String: Any], _ key: String) throws -> String {
        guard let v = args[key] as? String, !v.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw TargetLoaderError.corruptedData("Missing required argument '\(key)'.")
        }
        return v
    }

    private func requiredAddr(_ args: [String: Any], _ key: String) throws -> UInt32 {
        guard let v = parseOptionalAddr(args[key]) else {
            throw TargetLoaderError.corruptedData("Missing or invalid address argument '\(key)'.")
        }
        return v
    }

    private func parseOptionalAddr(_ value: Any?) -> UInt32? {
        if let n = value as? Int, n >= 0 { return UInt32(n) }
        if let n = value as? UInt32 { return n }
        if let s = value as? String { return BinaryRead.parseHexOrDecimal(s) }
        return nil
    }

    // MARK: - Tool Schema Definitions

    private func toolDefinitions() -> [[String: Any]] {
        [
            [
                "name": "inventory_input",
                "description": "Inspect an .adf, AmigaDOS HUNK, raw binary, or AREK bpstate directory.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "path": ["type": "string", "description": "Absolute path to file or bpstate folder"],
                        "base_address": ["type": "string", "description": "Optional load address (e.g. $30000 or 0x30000)"]
                    ],
                    "required": ["path"]
                ]
            ],
            [
                "name": "disassemble_range",
                "description": "Disassemble a target range with optional .disdeluxe project or IRA .cnf overlay.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "path": ["type": "string"],
                        "base_address": ["type": "string"],
                        "entry_point": ["type": "string"],
                        "project_path": ["type": "string"],
                        "cnf_path": ["type": "string"],
                        "start": ["type": "string"],
                        "end": ["type": "string"],
                        "max_rows": ["type": "integer"]
                    ],
                    "required": ["path"]
                ]
            ],
            [
                "name": "reclassify_region",
                "description": "Non-destructively reclassify an address range in a .disdeluxe project without deleting labels or comments.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "project_path": ["type": "string"],
                        "start": ["type": "string"],
                        "end": ["type": "string"],
                        "kind": ["type": "string", "description": "code, dataByte, dataWord, dataLong, text, jumpTable, copperList, structRegion, embeddedHunk"],
                        "note": ["type": "string"],
                        "path": ["type": "string", "description": "Optional target binary path to report orphaned annotations"]
                    ],
                    "required": ["project_path", "start", "end", "kind"]
                ]
            ],
            [
                "name": "set_label",
                "description": "Set or remove a label at an address in a .disdeluxe project.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "project_path": ["type": "string"],
                        "address": ["type": "string"],
                        "label": ["type": "string"]
                    ],
                    "required": ["project_path", "address"]
                ]
            ],
            [
                "name": "set_comment",
                "description": "Set or remove a comment or banner at an address in a .disdeluxe project.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "project_path": ["type": "string"],
                        "address": ["type": "string"],
                        "comment": ["type": "string"],
                        "is_banner": ["type": "boolean"]
                    ],
                    "required": ["project_path", "address"]
                ]
            ],
            [
                "name": "verify_roundtrip",
                "description": "Emit Motorola assembly, assemble with vasmm68k_mot -no-opt, and report byte-exact SHA-256 verification and diffs.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "path": ["type": "string"],
                        "base_address": ["type": "string"],
                        "entry_point": ["type": "string"],
                        "project_path": ["type": "string"],
                        "cnf_path": ["type": "string"],
                        "vasm_path": ["type": "string"]
                    ],
                    "required": ["path"]
                ]
            ],
            [
                "name": "import_ira_config",
                "description": "Import an IRA .cnf file into a .disdeluxe project bundle.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "cnf_path": ["type": "string"],
                        "project_path": ["type": "string"],
                        "path": ["type": "string"],
                        "base_address": ["type": "string"]
                    ],
                    "required": ["cnf_path", "project_path"]
                ]
            ],
            [
                "name": "export_ira_config",
                "description": "Export a .disdeluxe project bundle to IRA .cnf format.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "project_path": ["type": "string"],
                        "output_path": ["type": "string"]
                    ],
                    "required": ["project_path"]
                ]
            ],
            [
                "name": "search_anchors",
                "description": "Scan a target for semantic hardware and OS anchors (VPOSR, VHPOSR, AUDx, COPxLC, CLXDAT, input, IRQ/DMA, blitter, disk, LVOs).",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "path": ["type": "string"],
                        "base_address": ["type": "string"],
                        "entry_point": ["type": "string"],
                        "project_path": ["type": "string"],
                        "cnf_path": ["type": "string"],
                        "category": ["type": "string"]
                    ],
                    "required": ["path"]
                ]
            ],
            [
                "name": "hwscan_summary",
                "description": "Classify every subroutine by direct and transitive hardware boundaries (Pure RAM vs Blitter/Copper/Paula/Input/IRQ/Disk/OS).",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "path": ["type": "string"],
                        "base_address": ["type": "string"],
                        "entry_point": ["type": "string"],
                        "project_path": ["type": "string"],
                        "cnf_path": ["type": "string"],
                        "tag": ["type": "string"],
                        "pure_ram_only": ["type": "boolean"]
                    ],
                    "required": ["path"]
                ]
            ],
            [
                "name": "xrefs",
                "description": "Return incoming and outgoing cross-references and subroutine summary for an address.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "path": ["type": "string"],
                        "address": ["type": "string"],
                        "base_address": ["type": "string"],
                        "entry_point": ["type": "string"],
                        "project_path": ["type": "string"],
                        "cnf_path": ["type": "string"]
                    ],
                    "required": ["path", "address"]
                ]
            ],
            [
                "name": "resolve_indirect",
                "description": "Attach resolved indirect call/jump targets or a jump table definition to a .disdeluxe project.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "project_path": ["type": "string"],
                        "call_address": ["type": "string"],
                        "targets": ["type": "array", "items": ["type": "string"]],
                        "jump_table": [
                            "type": "object",
                            "properties": [
                                "table_address": ["type": "string"],
                                "base_address": ["type": "string"],
                                "entry_size": ["type": "string"],
                                "count": ["type": "integer"]
                            ]
                        ],
                        "path": ["type": "string"]
                    ],
                    "required": ["project_path", "call_address"]
                ]
            ],
            [
                "name": "disassemble_copper",
                "description": "Disassemble Copper list(s) with decoded RGB12 palette, BPLCON0 summary, and bitplane pointers.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "path": ["type": "string"],
                        "address": ["type": "string"],
                        "base_address": ["type": "string"],
                        "entry_point": ["type": "string"],
                        "project_path": ["type": "string"],
                        "cnf_path": ["type": "string"],
                        "max_instructions": ["type": "integer"]
                    ],
                    "required": ["path"]
                ]
            ],
            [
                "name": "vamiga_run_probe",
                "description": "Send RetroShell commands to a live vAmiga RPC server and return parsed CPU registers and responses.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "commands": ["type": "array", "items": ["type": "string"]],
                        "host": ["type": "string"],
                        "port": ["type": "integer"],
                        "timeout_seconds": ["type": "number"]
                    ],
                    "required": ["commands"]
                ]
            ],
            [
                "name": "ram_diff",
                "description": "Compare two RAM dumps, bpstate directories, or .uss snapshots and correlate changed bytes with labels and code xrefs.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "baseline_path": ["type": "string"],
                        "compare_path": ["type": "string"],
                        "base_address": ["type": "string"],
                        "target_path": ["type": "string"],
                        "project_path": ["type": "string"],
                        "max_runs": ["type": "integer"]
                    ],
                    "required": ["baseline_path", "compare_path"]
                ]
            ],
            [
                "name": "export_handoff",
                "description": "Export standalone assembly for AmigaPlayground or a raw slice + rip-manifest.json for RipDeluxe.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "destination": ["type": "string", "description": "amiga_playground or ripdeluxe"],
                        "path": ["type": "string"],
                        "output_dir": ["type": "string"],
                        "base_address": ["type": "string"],
                        "entry_point": ["type": "string"],
                        "project_path": ["type": "string"],
                        "subroutine_address": ["type": "string"],
                        "slice_address": ["type": "string"],
                        "slice_length": ["type": "integer"],
                        "name": ["type": "string"]
                    ],
                    "required": ["destination", "path", "output_dir"]
                ]
            ]
        ]
    }

    // MARK: - JSON-RPC Framing

    private func toolSuccess(_ payload: Any) -> [String: Any] {
        let text: String
        if let data = try? JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted, .sortedKeys]),
           let string = String(data: data, encoding: .utf8) {
            text = string
        } else {
            text = "{}"
        }
        return [
            "content": [["type": "text", "text": text]],
            "isError": false
        ]
    }

    private func toolError(_ message: String) -> [String: Any] {
        [
            "content": [["type": "text", "text": message]],
            "isError": true
        ]
    }

    private func makeResultResponse(id: Any?, result: Any) -> String? {
        serialize([
            "jsonrpc": "2.0",
            "id": id ?? NSNull(),
            "result": result
        ])
    }

    private func makeErrorResponse(id: Any?, code: Int, message: String) -> String? {
        serialize([
            "jsonrpc": "2.0",
            "id": id ?? NSNull(),
            "error": ["code": code, "message": message]
        ])
    }

    private func serialize(_ object: [String: Any]) -> String? {
        guard JSONSerialization.isValidJSONObject(object),
              let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]),
              let string = String(data: data, encoding: .utf8) else {
            return nil
        }
        return string
    }
}
