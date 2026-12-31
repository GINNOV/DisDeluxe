@testable import DisDeluxeCore
import Foundation
import Testing

@Suite("Phase 2 Analysis")
struct Phase2AnalysisTests {
    @Test("Resolves odd-byte custom chip registers and tags accurately")
    func oddByteHardwareRegisters() {
        #expect(HardwareSymbols.isHardwareAddress(0x00DF_F01F))
        #expect(HardwareSymbols.name(forAddress: 0x00DF_F01F) == "INTREQR+1")
        #expect(HardwareSymbols.tag(forAddress: 0x00DF_F01F) == .irqDMA)
        #expect(HardwareSymbols.name(forAddress: 0x00DF_F003) == "DMACONR+1")
        #expect(HardwareSymbols.tag(forAddress: 0x00DF_F003) == .blitter)
        #expect(HardwareSymbols.name(forAddress: 0x00DF_F017) == "POTGOR+1")
        #expect(HardwareSymbols.tag(forAddress: 0x00DF_F017) == .inputCollision)
        #expect(HardwareSymbols.description(forAddress: 0x00DF_F004) != nil)
        #expect(HardwareSymbols.lvoContextHint(forOffset: -456)?.contains("DoIO") == true)
    }

    @Test("Tracks constant base-register hardware accesses and Copper pointer writes")
    func baseRegisterHardwareTracking() throws {
        // lea ($00dff000).l,a5  -> 4bf9 00df f000
        // move.w #$7fff,$9a(a5) -> 3b7c 7fff 009a
        // move.w #$0020,$96(a5) -> 3b7c 0020 0096
        // move.l #$00030020,$80(a5) -> 2b7c 0003 0020 0080
        // rts -> 4e75
        var bytes = Data([
            0x4B, 0xF9, 0x00, 0xDF, 0xF0, 0x00,
            0x3B, 0x7C, 0x7F, 0xFF, 0x00, 0x9A,
            0x3B, 0x7C, 0x00, 0x20, 0x00, 0x96,
            0x2B, 0x7C, 0x00, 0x03, 0x00, 0x20, 0x00, 0x80,
            0x4E, 0x75
        ])
        // Pad to $30020 and append a minimal Copper list: END $ffff,$fffe
        bytes.append(Data(count: 4))
        bytes.append(contentsOf: [0xFF, 0xFF, 0xFF, 0xFE])

        let image = RawBinaryLoader.load(data: bytes, fileName: "base_reg.bin", baseAddress: 0x30000, entryPoints: [0x30000])
        let project = DisDeluxeProject.makeDefault(for: image)
        let listing = FlowAnalyzer.analyze(image: image, project: project)

        let intenaAddr = listing.allHardwareAddresses(at: 0x30006)
        let dmaconAddr = listing.allHardwareAddresses(at: 0x3000C)
        let copAddr = listing.allHardwareAddresses(at: 0x30012)
        #expect(intenaAddr.contains(0x00DF_F09A))
        #expect(dmaconAddr.contains(0x00DF_F096))
        #expect(copAddr.contains(0x00DF_F080))
        #expect(listing.discoveredCopperAddresses.contains(0x30020))

        let anchors = SemanticAnchorScanner.scan(image: image, project: project, listing: listing)
        #expect(anchors.contains { $0.registerName == "INTENA" })
        #expect(anchors.contains { $0.registerName == "DMACON" })
        #expect(anchors.contains { $0.registerName == "COP1LCH" })

        let hw = HWScanAnalyzer.analyze(listing: listing, project: project)
        let entry = try #require(hw.entries.first { $0.address == 0x30000 })
        #expect(!entry.isPureRAM)
        #expect(entry.directTags.contains(.irqDMA))
        #expect(entry.directTags.contains(.copper))
    }

    @Test("Propagates transitive hardware tags and terminates safely on recursive cycles")
    func transitiveHWScanAndCycles() throws {
        // $30000 sub_A (pure RAM): bsr.s sub_B (+0x04 -> $30004); rts
        // $30004 sub_B (blitter):  move.w #$0001,($00dff058).l; rts
        // $3000E sub_C (pure RAM): bsr.s sub_D ($30012); rts
        // $30012 sub_D (pure RAM): bsr.s sub_C ($3000E); rts
        let bytes = Data([
            0x61, 0x02, 0x4E, 0x75,                                     // $30000: bsr.s $30004; rts
            0x33, 0xFC, 0x00, 0x01, 0x00, 0xDF, 0xF0, 0x58, 0x4E, 0x75, // $30004: move.w #1,BLTSIZE; rts
            0x61, 0x02, 0x4E, 0x75,                                     // $3000E: bsr.s $30012; rts
            0x61, 0xFA, 0x4E, 0x75                                      // $30012: bsr.s $3000E; rts
        ])
        let image = RawBinaryLoader.load(data: bytes, fileName: "transitive.bin", baseAddress: 0x30000, entryPoints: [0x30000, 0x3000E])
        let project = DisDeluxeProject.makeDefault(for: image)
        let listing = FlowAnalyzer.analyze(image: image, project: project)
        let report = HWScanAnalyzer.analyze(listing: listing, project: project)

        let subA = try #require(report.entries.first { $0.address == 0x30000 })
        let subB = try #require(report.entries.first { $0.address == 0x30004 })
        let subC = try #require(report.entries.first { $0.address == 0x3000E })
        let subD = try #require(report.entries.first { $0.address == 0x30012 })

        #expect(subA.directTags.isEmpty)
        #expect(subA.transitiveTags == [.blitter])
        #expect(!subA.isPureRAM)
        #expect(subB.directTags == [.blitter])
        #expect(subC.isPureRAM)
        #expect(subD.isPureRAM)
        #expect(report.pureRAMCount == 2)
        #expect(report.hardwareTouchingCount == 2)
    }

    @Test("CopperAnalyzer decodes palette, BPLCON0 depth, bitplane pointers, and END")
    func copperAnalyzer() throws {
        // BPLCON0 = $5200 (5 bpl, color)
        // DIWSTRT = $2C81, DIWSTOP = $2CC1
        // BPL1PTH = $0004, BPL1PTL = $0000 -> $00040000
        // COLOR00 = $0123, COLOR01 = $0F80
        // WAIT $5001, $FFFE
        // END  $FFFF, $FFFE
        let words: [UInt16] = [
            0x0100, 0x5200,
            0x008E, 0x2C81,
            0x0090, 0x2CC1,
            0x00E0, 0x0004,
            0x00E2, 0x0000,
            0x0180, 0x0123,
            0x0182, 0x0F80,
            0x5001, 0xFFFE,
            0xFFFF, 0xFFFE
        ]
        var bytes = Data()
        for w in words {
            bytes.append(UInt8(w >> 8))
            bytes.append(UInt8(w & 0xFF))
        }

        let image = RawBinaryLoader.load(data: bytes, fileName: "copper.bin", baseAddress: 0x30000)
        let rep = try #require(CopperAnalyzer.analyze(at: 0x30000, in: image))
        #expect(rep.terminatedByEnd)
        #expect(rep.bitplaneDepth == 5)
        #expect(rep.diwstrt == 0x2C81)
        #expect(rep.diwstop == 0x2CC1)
        #expect(rep.bitplanes.first?.combinedAddress == 0x0004_0000)
        #expect(rep.palette.count == 2)
        #expect(rep.palette[0].rgb12 == 0x0123)
        #expect(rep.palette[1].rgb12 == 0x0F80)
        #expect(rep.moveCount == 7)
        #expect(rep.waitCount == 1)
    }

    @Test("Resolving indirect call unlocks target code and keeps round-trip bit-exact")
    func resolveIndirectRoundTrip() throws {
        guard FileManager.default.isExecutableFile(atPath: RoundTripVerifier.defaultVasmPath) else {
            return
        }
        // $30000: jsr (a5); rts
        // $30004: nop; rts (target only reachable via indirect resolution)
        let bytes = Data([0x4E, 0x95, 0x4E, 0x75, 0x4E, 0x71, 0x4E, 0x75])
        let image = RawBinaryLoader.load(data: bytes, fileName: "indirect.bin", baseAddress: 0x30000, entryPoints: [0x30000])
        var project = DisDeluxeProject.makeDefault(for: image)

        let before = FlowAnalyzer.analyze(image: image, project: project)
        #expect(before.instructions[0x30004] == nil)
        #expect(before.issues.contains { $0.kind == .unresolvedIndirect && $0.address == 0x30000 })

        project.addIndirectTargets([0x30004], at: 0x30000)
        let after = FlowAnalyzer.analyze(image: image, project: project)
        #expect(after.instructions[0x30004] != nil)
        #expect(!after.issues.contains { $0.kind == .unresolvedIndirect && $0.address == 0x30000 })

        let verified = RoundTripVerifier.verify(image: image, project: project, listing: after)
        #expect(verified.matched)
    }
}
