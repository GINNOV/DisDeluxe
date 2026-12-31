@testable import DisDeluxeCore
import Foundation
import Testing

private final class MockVAmigaTransport: VAmigaTransport, @unchecked Sendable {
    var handler: (String) throws -> String
    var sentLines: [String] = []

    init(_ handler: @escaping (String) throws -> String) {
        self.handler = handler
    }

    func sendLine(_ line: String) throws -> String {
        sentLines.append(line)
        return try handler(line)
    }
}

@Suite("Phase 3 & 4 Runtime & Handoff")
struct Phase3And4Tests {
    @Test("VAmigaConfigPatcher patches [SRV] section, backs up, and restores verbatim")
    func configPatcherRoundTrip() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("disdeluxe-vini-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let iniURL = tmpDir.appendingPathComponent("vAmiga.ini")
        let original = "[GEN]\nWARP=0\n"
        try original.write(to: iniURL, atomically: true, encoding: .utf8)

        let patcher = VAmigaConfigPatcher()
        let config = VAmigaServerConfig(rpcPort: 9081, configPath: iniURL.path)
        let patched = try patcher.apply(config: config)
        let patchedText = try String(contentsOf: iniURL, encoding: .utf8)
        #expect(patchedText.contains("[SRV]"))
        #expect(patchedText.contains("PORT1=9081"))
        #expect(patchedText.contains("AUTORUN1=1"))
        #expect(patched.backupPath != nil)

        try patcher.restore(config: patched)
        let restored = try String(contentsOf: iniURL, encoding: .utf8)
        #expect(restored == original)
        #expect(!FileManager.default.fileExists(atPath: patched.backupPath!))
    }

    @Test("VAmigaRPCClient and output parser handle retroshell JSON-RPC and CPU dumps")
    func vAmigaRPCAndParser() throws {
        let mock = MockVAmigaTransport { line in
            if line.contains("r cpu") {
                return """
                {"id":2,"jsonrpc":"2.0","result":"PC: $00030040 SR: $2700\\nD0: 00000005 D1: 0000000A\\nA0: 0003236C A7: 0000F000"}
                """
            }
            return """
            {"id":1,"jsonrpc":"2.0","result":"RetroShell running"}
            """
        }

        let client = VAmigaRPCClient(transport: mock)
        let result = VAmigaProbeRunner.run(commands: ["server", "r cpu"], client: client)
        #expect(result.connected)
        #expect(result.errors.isEmpty)
        #expect(mock.sentLines.count == 2)
        let cpu = try #require(result.parsedCPU)
        #expect(cpu.pc == 0x30040)
        #expect(cpu.sr == 0x2700)
        #expect(cpu.dataRegisters[0] == 5)
        #expect(cpu.dataRegisters[1] == 0x0A)
        #expect(cpu.addressRegisters[0] == 0x3236C)
        #expect(cpu.addressRegisters[7] == 0xF000)

        let dump = VAmigaOutputParser.parseHexDump(from: "00030040: 61 00 22 aa 70 05\n00030046: 4e75\n")
        #expect(dump == Data([0x61, 0x00, 0x22, 0xAA, 0x70, 0x05, 0x4E, 0x75]))
    }

    @Test("BPStateWriter round-trips cleanly through BPStateLoader")
    func bpStateRoundTrip() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("disdeluxe-bp-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        var chip = Data(count: 1024)
        chip[0x40] = 0x4E; chip[0x41] = 0x75
        var regs = Array(repeating: UInt16(0), count: 256)
        regs[0x96 / 2] = 0x8200
        let cpu = VAmigaCPURegisters(
            pc: 0x0040,
            sr: 0x2700,
            dataRegisters: [1, 2, 3, 4, 5, 6, 7, 8],
            addressRegisters: [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0xF000],
            usp: 0xE800
        )

        try BPStateWriter.write(chipRAM: chip, customRegisters: regs, cpu: cpu, to: tmpDir)
        let loaded = try BPStateLoader.load(directoryURL: tmpDir)
        let bp = try #require(loaded.bpState)
        #expect(bp.pc == 0x0040)
        #expect(bp.sr == 0x2700)
        #expect(bp.dataRegisters == cpu.dataRegisters)
        #expect(bp.addressRegisters == cpu.addressRegisters)
        #expect(bp.otherStackPointer == 0xE800)
        #expect(bp.customRegister(offset: 0x96) == 0x8200)
    }

    @Test("UAESnapshotLoader reads synthetic ASF CRAM and CPU chunks")
    func uaeSnapshotLoader() throws {
        func appendU32(_ v: UInt32, to d: inout Data) {
            d.append(contentsOf: [UInt8((v >> 24) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)])
        }

        var uss = Data("ASF ".utf8)
        appendU32(1, to: &uss) // version
        appendU32(0, to: &uss) // flags

        // CPU chunk (8 + 76 = 84 bytes)
        uss.append(contentsOf: Array("CPU ".utf8))
        appendU32(84, to: &uss)
        appendU32(0, to: &uss) // cpu version
        for i in 0..<8 { appendU32(UInt32(i), to: &uss) }
        for i in 0..<8 { appendU32(UInt32(0x1000 + i), to: &uss) }
        appendU32(0x30040, to: &uss) // PC
        uss.append(contentsOf: [0x27, 0x00, 0x00, 0x00]) // SR + pad

        // CRAM chunk (8 + 512 = 520 bytes)
        var cram = Data(count: 512)
        cram[0x40] = 0x4E; cram[0x41] = 0x75
        uss.append(contentsOf: Array("CRAM".utf8))
        appendU32(UInt32(8 + cram.count), to: &uss)
        uss.append(cram)

        uss.append(contentsOf: Array("END ".utf8))
        appendU32(8, to: &uss)

        #expect(UAESnapshotLoader.isUAESnapshot(uss))
        let image = try UAESnapshotLoader.load(data: uss, fileName: "test.uss")
        let bp = try #require(image.bpState)
        #expect(bp.pc == 0x30040)
        #expect(bp.sr == 0x2700)
        #expect(bp.chipRAMSize == 512)
    }

    @Test("RAMDiffEngine pinpoints changed bytes and correlates labels and xrefs")
    func ramDiffCorrelation() throws {
        // $30000: move.w #$0001,($00030010).l ; rts
        var before = Data([0x33, 0xFC, 0x00, 0x01, 0x00, 0x03, 0x00, 0x10, 0x4E, 0x75])
        before.append(Data(count: 16))
        var after = before
        after[0x10] = 0x00
        after[0x11] = 0x42

        let image = RawBinaryLoader.load(data: before, fileName: "ram.bin", baseAddress: 0x30000, entryPoints: [0x30000])
        var project = DisDeluxeProject.makeDefault(for: image)
        project.setLabel("score_var", at: 0x30010)
        let listing = FlowAnalyzer.analyze(image: image, project: project)

        let report = RAMDiffEngine.diff(
            baseline: before,
            compare: after,
            baseAddress: 0x30000,
            project: project,
            listing: listing
        )
        #expect(report.changedByteCount == 1)
        #expect(report.runs.count == 1)
        #expect(report.runs[0].address == 0x30011)
        #expect(report.runs[0].afterBytes == Data([0x42]))

        // Also verify exact start address correlation when byte 0x10 changes
        after[0x10] = 0x01
        let report2 = RAMDiffEngine.diff(
            baseline: before,
            compare: after,
            baseAddress: 0x30000,
            project: project,
            listing: listing
        )
        #expect(report2.runs[0].address == 0x30010)
        #expect(report2.runs[0].label == "score_var")
        #expect(report2.runs[0].referencingCodeAddresses.contains(0x30000))
    }

    @Test("SuiteHandoffExporter creates buildable AmigaPlayground .s and RipDeluxe manifest")
    func suiteHandoffExports() throws {
        // $30000: move.w #$7fff,($00dff09a).l ; rts
        var bytes = Data([0x33, 0xFC, 0x7F, 0xFF, 0x00, 0xDF, 0xF0, 0x9A, 0x4E, 0x75])
        bytes.append(Data(count: 64))
        let image = RawBinaryLoader.load(data: bytes, fileName: "demo.bin", baseAddress: 0x30000, entryPoints: [0x30000])
        let project = DisDeluxeProject.makeDefault(for: image)
        let listing = FlowAnalyzer.analyze(image: image, project: project)

        let asm = SuiteHandoffExporter.exportForAmigaPlayground(
            image: image,
            project: project,
            listing: listing,
            subroutineAddress: 0x30000
        )
        #expect(asm.contains("INTENA"))
        #expect(asm.contains("equ $dff09a"))

        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("disdeluxe-handoff-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        if FileManager.default.isExecutableFile(atPath: RoundTripVerifier.defaultVasmPath) {
            let srcURL = tmpDir.appendingPathComponent("sub.s")
            let binURL = tmpDir.appendingPathComponent("sub.bin")
            try asm.write(to: srcURL, atomically: true, encoding: .utf8)
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: RoundTripVerifier.defaultVasmPath)
            proc.arguments = ["-no-opt", "-quiet", "-Fbin", "-o", binURL.path, srcURL.path]
            proc.standardInput = FileHandle.nullDevice
            try proc.run()
            proc.waitUntilExit()
            #expect(proc.terminationStatus == 0)
        }

        // RipDeluxe slice export with Copper palette hint
        var copData = Data()
        for w: UInt16 in [0x0100, 0x5200, 0x0180, 0x0F42, 0xFFFF, 0xFFFE] {
            copData.append(UInt8(w >> 8)); copData.append(UInt8(w & 0xFF))
        }
        let copImg = RawBinaryLoader.load(data: copData, fileName: "gfx.bin", baseAddress: 0x30000)
        let copList = try #require(CopperAnalyzer.analyze(at: 0x30000, in: copImg))
        let res = try SuiteHandoffExporter.exportForRipDeluxe(
            image: image,
            address: 0x30010,
            length: 32,
            name: "tile_bank",
            outputDirectory: tmpDir,
            copperLists: [copList]
        )
        #expect(FileManager.default.fileExists(atPath: res.binaryURL.path))
        #expect(FileManager.default.fileExists(atPath: res.manifestURL.path))
        #expect(res.manifest.suggestedKind == "planar")
        #expect(res.manifest.inferredBitplanes == 5)
        #expect(res.manifest.copperPaletteRGB12 == ["$F42"])
    }
}
