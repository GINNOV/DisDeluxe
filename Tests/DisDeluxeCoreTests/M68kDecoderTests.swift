@testable import DisDeluxeCore
import Foundation
import Testing

@Suite("MC68000 Decoder & Round-Trip")
struct M68kDecoderTests {
    @Test("Decodes core instructions and preserves exact encodings")
    func coreOpcodes() {
        // 6100 0026 = bsr.w $30028 (at $30000)
        let bsr = M68kDecoder.decode(bytes: Data([0x61, 0x00, 0x00, 0x26]), baseOffset: 0, address: 0x30000)
        #expect(bsr?.fullMnemonic == "bsr.w")
        #expect(bsr?.flow == .call(0x30028))

        // 4e75 = rts
        let rts = M68kDecoder.decode(bytes: Data([0x4E, 0x75]), baseOffset: 0, address: 0x30028)
        #expect(rts?.fullMnemonic == "rts")
        #expect(rts?.flow == .return)

        // 60fe = bra.s $30000
        let braS = M68kDecoder.decode(bytes: Data([0x60, 0xFE]), baseOffset: 0, address: 0x30000)
        #expect(braS?.fullMnemonic == "bra.s")
        #expect(braS?.flow == .unconditionalBranch(0x30000))

        // 60ff = 68020 long branch -> invalid on 68000
        let braL = M68kDecoder.decode(bytes: Data([0x60, 0xFF, 0x00, 0x00]), baseOffset: 0, address: 0x30000)
        #expect(braL?.flow == .invalid)

        // 2028 0000 = move.l 0(a0),d0 (must keep explicit 0(a0))
        let disp0 = M68kDecoder.decode(bytes: Data([0x20, 0x28, 0x00, 0x00]), baseOffset: 0, address: 0x30000)
        #expect(disp0 != nil)
        #expect(M68kFormatter.formatLine(disp0!) == "move.l 0(a0),d0")

        // 3038 0100 = move.w ($0100).w,d0
        let absW = M68kDecoder.decode(bytes: Data([0x30, 0x38, 0x01, 0x00]), baseOffset: 0, address: 0x30000)
        #expect(absW != nil)
        #expect(M68kFormatter.formatLine(absW!) == "move.w ($0100).w,d0")

        // 3039 00df f004 = move.w ($00dff004).l,d0
        let absL = M68kDecoder.decode(bytes: Data([0x30, 0x39, 0x00, 0xDF, 0xF0, 0x04]), baseOffset: 0, address: 0x30000)
        #expect(absL != nil)
        #expect(absL?.hardwareAddresses == [0x00DF_F004])
        #expect(M68kFormatter.formatLine(absL!) == "move.w ($00dff004).l,d0")

        // 48e7 fffe = movem.l d0-d7/a0-a6,-(a7) (reversed mask!)
        let push = M68kDecoder.decode(bytes: Data([0x48, 0xE7, 0xFF, 0xFE]), baseOffset: 0, address: 0x30000)
        #expect(push != nil)
        #expect(M68kFormatter.formatLine(push!) == "movem.l d0-d7/a0-a6,-(a7)")

        // 4cdf 7fff = movem.l (a7)+,d0-d7/a0-a6 (normal mask)
        let pop = M68kDecoder.decode(bytes: Data([0x4C, 0xDF, 0x7F, 0xFF]), baseOffset: 0, address: 0x30000)
        #expect(pop != nil)
        #expect(M68kFormatter.formatLine(pop!) == "movem.l (a7)+,d0-d7/a0-a6")

        // 0600 ff42 = addi.b #$42,d0 with non-zero upper byte -> non-canonical (dc.w fallback)
        let badImm = M68kDecoder.decode(bytes: Data([0x06, 0x00, 0xFF, 0x42]), baseOffset: 0, address: 0x30000)
        #expect(badImm?.isCanonical == false)
        #expect(M68kFormatter.formatLine(badImm!) == "dc.w $0600,$ff42")

        // Line-A and Line-F invalid on 68000
        #expect(M68kDecoder.decode(bytes: Data([0xA0, 0x00]), baseOffset: 0, address: 0x30000)?.flow == .invalid)
        #expect(M68kDecoder.decode(bytes: Data([0xF0, 0x00]), baseOffset: 0, address: 0x30000)?.flow == .invalid)

        // 4eae fe68 = jsr -408(a6) -> LVO recorded
        let lvo = M68kDecoder.decode(bytes: Data([0x4E, 0xAE, 0xFE, 0x38]), baseOffset: 0, address: 0x30000)
        #expect(lvo?.lvoOffset == -456)
        #expect(HardwareSymbols.lvoName(forOffset: -456) == "DoIO")
    }

    @Test("Bit-exact round-trip through vasmm68k_mot -no-opt on all instruction families")
    func syntheticRoundTrip() throws {
        guard FileManager.default.isExecutableFile(atPath: RoundTripVerifier.defaultVasmPath) else {
            return
        }

        let asm = """
            org $30000
        start:
            movem.l d0-d7/a0-a6,-(a7)
            bsr.w helper
            moveq #5,d0
            move.w #$7fff,($00dff09a).l
            move.w ($0100).w,d1
            move.l 0(a0),d2
            move.b #$12,d3
            addi.b #$03,d3
            subi.w #$0040,d4
            cmpi.l #$00030000,d5
            ori.b #$0f,ccr
            addq.l #8,a0
            subq.w #1,d0
            btst #5,($00dff01f).l
            bchg d0,d1
            lsl.w #2,d1
            rol.l #1,d2
            mulu.w d1,d2
            divs.w #3,d2
            swap d2
            ext.l d2
            lea helper(pc),a1
            move.w 4(a1,d0.w),d6
            pea 0(a7)
            addq.l #4,a7
            move.l d0,d7
            dbra d0,loop
        loop:
            beq.s done
            nop
        done:
            movem.l (a7)+,d0-d7/a0-a6
            rts
        helper:
            link a5,#-4
            move.w table(pc,d0.w),d0
            unlk a5
            rts
        table:
            dc.w $0001,$0002,$0003,$0004
        """

        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("disdeluxe-m68k-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let srcURL = tmpDir.appendingPathComponent("test.s")
        let binURL = tmpDir.appendingPathComponent("test.bin")
        try asm.write(to: srcURL, atomically: true, encoding: .utf8)

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: RoundTripVerifier.defaultVasmPath)
        proc.arguments = ["-no-opt", "-quiet", "-Fbin", "-o", binURL.path, srcURL.path]
        proc.standardInput = FileHandle.nullDevice
        try proc.run()
        proc.waitUntilExit()
        #expect(proc.terminationStatus == 0)

        let binData = try Data(contentsOf: binURL)
        let image = RawBinaryLoader.load(data: binData, fileName: "test.bin", baseAddress: 0x30000, entryPoints: [0x30000])
        let project = DisDeluxeProject.makeDefault(for: image)
        let listing = FlowAnalyzer.analyze(image: image, project: project)
        #expect(listing.instructions.count >= 25)

        let result = RoundTripVerifier.verify(image: image, project: project, listing: listing)
        #expect(result.matched, "Mismatch: \(result.mismatches.first.map { "\($0)" } ?? result.vasmOutput)")
        #expect(result.originalSHA256 == result.reassembledSHA256)
    }
}
