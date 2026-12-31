@testable import DisDeluxeCore
import Foundation
import Testing

@Suite("MCP Server")
struct MCPServerTests {
    private func call(_ server: DisDeluxeMCPServer, id: Int, method: String, params: [String: Any] = [:]) throws -> [String: Any] {
        let req: [String: Any] = ["jsonrpc": "2.0", "id": id, "method": method, "params": params]
        let reqStr = String(data: try JSONSerialization.data(withJSONObject: req), encoding: .utf8)!
        let respStr = try #require(server.handleRequestLine(reqStr))
        return try #require(JSONSerialization.jsonObject(with: Data(respStr.utf8)) as? [String: Any])
    }

    @Test("Handles initialize, ping, tools/list, and end-to-end tool calls")
    func endToEndTools() throws {
        let server = DisDeluxeMCPServer()

        let initResp = try call(server, id: 1, method: "initialize", params: ["protocolVersion": "2024-11-05"])
        let initResult = try #require(initResp["result"] as? [String: Any])
        let serverInfo = try #require(initResult["serverInfo"] as? [String: Any])
        #expect(serverInfo["name"] as? String == "disdeluxe")

        let pingResp = try call(server, id: 2, method: "ping")
        #expect(pingResp["result"] != nil)

        let listResp = try call(server, id: 3, method: "tools/list")
        let listResult = try #require(listResp["result"] as? [String: Any])
        let tools = try #require(listResult["tools"] as? [[String: Any]])
        #expect(tools.count == 13)

        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("disdeluxe-mcp-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let binURL = tmpDir.appendingPathComponent("tiny.bin")
        let projURL = tmpDir.appendingPathComponent("tiny.disdeluxe")
        let cnfURL = tmpDir.appendingPathComponent("tiny.cnf")
        try Data([0x4E, 0x71, 0x4E, 0x75]).write(to: binURL)

        let invResp = try call(server, id: 4, method: "tools/call", params: [
            "name": "inventory_input",
            "arguments": ["path": binURL.path, "base_address": "$30000"]
        ])
        let invResult = try #require(invResp["result"] as? [String: Any])
        #expect(invResult["isError"] as? Bool == false)

        let image = RawBinaryLoader.load(data: Data([0x4E, 0x71, 0x4E, 0x75]), fileName: "tiny.bin", baseAddress: 0x30000)
        try DisDeluxeProject.makeDefault(for: image).save(to: projURL)

        let lblResp = try call(server, id: 5, method: "tools/call", params: [
            "name": "set_label",
            "arguments": ["project_path": projURL.path, "address": "$30000", "label": "tiny_entry"]
        ])
        #expect((lblResp["result"] as? [String: Any])?["isError"] as? Bool == false)

        let recResp = try call(server, id: 6, method: "tools/call", params: [
            "name": "reclassify_region",
            "arguments": ["project_path": projURL.path, "start": "$30000", "end": "$30004", "kind": "dataWord", "path": binURL.path]
        ])
        #expect((recResp["result"] as? [String: Any])?["isError"] as? Bool == false)

        let expResp = try call(server, id: 7, method: "tools/call", params: [
            "name": "export_ira_config",
            "arguments": ["project_path": projURL.path, "output_path": cnfURL.path]
        ])
        #expect((expResp["result"] as? [String: Any])?["isError"] as? Bool == false)
        let cnfText = try String(contentsOf: cnfURL, encoding: .utf8)
        #expect(cnfText.contains("tiny_entry"))

        if FileManager.default.isExecutableFile(atPath: RoundTripVerifier.defaultVasmPath) {
            let verResp = try call(server, id: 8, method: "tools/call", params: [
                "name": "verify_roundtrip",
                "arguments": ["path": binURL.path, "project_path": projURL.path]
            ])
            let verResult = try #require(verResp["result"] as? [String: Any])
            let content = try #require((verResult["content"] as? [[String: Any]])?.first?["text"] as? String)
            #expect(content.contains("\"matched\" : true"))
        }

        // Exercise Phase 2 MCP tools on a synthetic hardware/indirect/copper binary
        let p2URL = tmpDir.appendingPathComponent("p2.bin")
        let p2ProjURL = tmpDir.appendingPathComponent("p2.disdeluxe")
        let p2Bytes = Data([
            0x33, 0xFC, 0x00, 0x01, 0x00, 0xDF, 0xF0, 0x58, // move.w #1,BLTSIZE
            0x4E, 0x95,                                     // jsr (a5)
            0x4E, 0x75,                                     // rts
            0x4E, 0x71, 0x4E, 0x75,                         // $3000c: nop; rts
            0x01, 0x80, 0x0F, 0x00, 0xFF, 0xFF, 0xFF, 0xFE  // $30010: COLOR00=$F00; END
        ])
        try p2Bytes.write(to: p2URL)
        let p2Image = RawBinaryLoader.load(data: p2Bytes, fileName: "p2.bin", baseAddress: 0x30000, entryPoints: [0x30000])
        try DisDeluxeProject.makeDefault(for: p2Image).save(to: p2ProjURL)

        let anchorResp = try call(server, id: 9, method: "tools/call", params: [
            "name": "search_anchors",
            "arguments": ["path": p2URL.path, "project_path": p2ProjURL.path]
        ])
        let anchorText = try #require(((anchorResp["result"] as? [String: Any])?["content"] as? [[String: Any]])?.first?["text"] as? String)
        #expect(anchorText.contains("BLTSIZE"))

        let hwResp = try call(server, id: 10, method: "tools/call", params: [
            "name": "hwscan_summary",
            "arguments": ["path": p2URL.path, "project_path": p2ProjURL.path]
        ])
        let hwText = try #require(((hwResp["result"] as? [String: Any])?["content"] as? [[String: Any]])?.first?["text"] as? String)
        #expect(hwText.contains("Blitter"))

        let indResp = try call(server, id: 11, method: "tools/call", params: [
            "name": "resolve_indirect",
            "arguments": [
                "project_path": p2ProjURL.path,
                "call_address": "$30008",
                "targets": ["$3000c"],
                "path": p2URL.path
            ]
        ])
        let indText = try #require(((indResp["result"] as? [String: Any])?["content"] as? [[String: Any]])?.first?["text"] as? String)
        #expect(indText.contains("\"remaining_unresolved_indirects\" : 0"))

        let xrefResp = try call(server, id: 12, method: "tools/call", params: [
            "name": "xrefs",
            "arguments": ["path": p2URL.path, "project_path": p2ProjURL.path, "address": "$3000c"]
        ])
        let xrefText = try #require(((xrefResp["result"] as? [String: Any])?["content"] as? [[String: Any]])?.first?["text"] as? String)
        #expect(xrefText.contains("$030008"))

        let copResp = try call(server, id: 13, method: "tools/call", params: [
            "name": "disassemble_copper",
            "arguments": ["path": p2URL.path, "base_address": "$30000", "address": "$30010"]
        ])
        let copText = try #require(((copResp["result"] as? [String: Any])?["content"] as? [[String: Any]])?.first?["text"] as? String)
        #expect(copText.contains("COLOR00"))
        #expect(copText.contains("$F00"))
    }
}
