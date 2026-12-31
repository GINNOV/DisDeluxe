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
        ("export_ira_config", "Export a .disdeluxe project to IRA .cnf format")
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
            let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.1.0"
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
