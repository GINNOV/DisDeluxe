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
        #expect(tools.count == 8)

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
    }
}
