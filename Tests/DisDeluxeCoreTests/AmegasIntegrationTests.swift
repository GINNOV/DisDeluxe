@testable import DisDeluxeCore
import Foundation
import Testing

@Suite("Amegas Integration Fixtures")
struct AmegasIntegrationTests {
    private static func fixtureRoot() -> URL? {
        guard let path = ProcessInfo.processInfo.environment["DISDELUXE_AMEGAS_RE_PATH"],
              !path.isEmpty,
              FileManager.default.fileExists(atPath: path) else {
            return nil
        }
        return URL(fileURLWithPath: path, isDirectory: true)
    }

    @Test("stage1.bin decodes bsr.w, detects IFF, decodes Copper, and round-trips bit-exact")
    func stage1Fixture() throws {
        guard let root = Self.fixtureRoot() else { return }
        let url = root.appendingPathComponent("assets/raw/stage1.bin")
        let image = try TargetLoader.load(url: url, rawBaseAddress: 0x30000, rawEntryPoints: [0x30000])

        let firstInst = try #require(M68kDecoder.decode(from: image, at: 0x30000))
        #expect(firstInst.fullMnemonic == "bsr.w")
        #expect(firstInst.flow == .call(0x30028))

        #expect(image.signatures.contains { $0.kind == .iffForm("ILBM") && $0.fileOffset == 0x338 })

        var project = DisDeluxeProject.makeDefault(for: image)
        project.reclassify(range: 0x3013A..<0x3017A, to: .copperList)
        let listing = FlowAnalyzer.analyze(image: image, project: project)
        let copperMoves = listing.rows.compactMap { row -> String? in
            if case .copperLine("MOVE", let detail, _) = row.kind { return detail }
            return nil
        }
        #expect(copperMoves.contains { $0.contains("DMACON") })
        #expect(copperMoves.contains { $0.contains("BPLCON0") })
        #expect(copperMoves.contains { $0.contains("DIWSTRT") })
        #expect(copperMoves.contains { $0.contains("DIWSTOP") })

        if FileManager.default.isExecutableFile(atPath: RoundTripVerifier.defaultVasmPath) {
            let result = RoundTripVerifier.verify(image: image, project: project, listing: listing)
            #expect(result.matched, "stage1.bin mismatch: \(result.mismatches.first.map { "\($0)" } ?? result.vasmOutput)")
        }

        let copperRep = try #require(CopperAnalyzer.analyze(at: 0x3013A, in: image))
        #expect(copperRep.instructions.contains { $0.registerName == "DMACON" })
        #expect(copperRep.instructions.contains { $0.registerName == "BPLCON0" })
        #expect(copperRep.instructions.contains { $0.registerName == "DIWSTRT" })
        #expect(copperRep.instructions.contains { $0.registerName == "DIWSTOP" })
        #expect(copperRep.bitplanes.count >= 5)

        let tmpOut = FileManager.default.temporaryDirectory
            .appendingPathComponent("disdeluxe-stage1-rip-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpOut) }
        let ripRes = try SuiteHandoffExporter.exportForRipDeluxe(
            image: image,
            address: 0x30338,
            length: 13_210,
            name: "stage1_splash",
            outputDirectory: tmpOut,
            copperLists: [copperRep]
        )
        #expect(FileManager.default.fileExists(atPath: ripRes.binaryURL.path))
        #expect(FileManager.default.fileExists(atPath: ripRes.manifestURL.path))
        #expect(ripRes.manifest.sliceLength == 13_210)
        #expect(ripRes.manifest.suggestedKind == "planar")
    }

    @Test("pal.bin detects embedded HUNK, filters roots, preserves annotations, and round-trips bit-exact")
    func palFixture() throws {
        guard let root = Self.fixtureRoot() else { return }
        let url = root.appendingPathComponent("assets/raw/pal.bin")
        let image = try TargetLoader.load(url: url, rawBaseAddress: 0x30000, rawEntryPoints: [0x30040])

        #expect(image.rawBytes.count == 304_128)
        // Actual embedded levels_embedded.hunk payload sits at file offset 0x278A0 ($0578A0);
        // $032D98 is the zeroed runtime pointer slot.
        #expect(image.signatures.contains { $0.kind == .amigaHunk && $0.address == 0x578A0 })
        #expect(image.signatures.contains { $0.kind == .iffForm("ILBM") && $0.address == 0x62D78 })

        // Load roots.txt (234) and roots_clean.txt (84)
        let rootsText = try String(contentsOf: root.appendingPathComponent("build/roots.txt"), encoding: .utf8)
        let allRoots = rootsText.split(whereSeparator: \.isNewline).compactMap { UInt32($0.trimmingCharacters(in: .whitespaces), radix: 16) }
        #expect(allRoots.count == 234)

        let cleanText = try String(contentsOf: root.appendingPathComponent("build/roots_clean.txt"), encoding: .utf8)
        let cleanRoots = Set(cleanText.split(whereSeparator: \.isNewline).compactMap { UInt32($0.trimmingCharacters(in: .whitespaces), radix: 16) })
        #expect(cleanRoots.count == 84)

        let (accepted, rejected) = RootQualityScorer.filterCandidateRoots(allRoots, in: image)
        let acceptedSet = Set(accepted)
        let rejectedSet = Set(rejected.map(\.address))

        // Genuine code roots from pal.bin must be accepted
        let knownCodeRoots: [UInt32] = [0x30040, 0x30D5E, 0x30DCA, 0x30E30, 0x30EDE, 0x3131C, 0x31328, 0x31352, 0x31366, 0x31470, 0x3147A]
        for codeRoot in knownCodeRoots {
            #expect(acceptedSet.contains(codeRoot), "Expected code root \(BinaryRead.formatHex(codeRoot)) to be accepted")
        }

        // ASCII strings, zeroed BSS buffers, and data-region false positives must be rejected
        let knownDataFalsePositives: [UInt32] = [0x30458, 0x3098C, 0x30CCC, 0x321A4, 0x32368, 0x342CE, 0x34592]
        for dataAddr in knownDataFalsePositives {
            #expect(rejectedSet.contains(dataAddr), "Expected data address \(BinaryRead.formatHex(dataAddr)) to be rejected")
        }
        let dataRangeRejected = rejected.filter { $0.address >= 0x32C88 && $0.address < 0x33FFA }
        #expect(!dataRangeRejected.isEmpty)

        var project = DisDeluxeProject.makeDefault(for: image)
        project.setLabel("game_entry", at: 0x30040)
        project.setComment("Amegas PAL entry", at: 0x30040)
        project.reclassify(range: 0x578A0..<0x5B7B8, to: .embeddedHunk)
        #expect(project.labels[0x30040] == "game_entry")
        #expect(project.comments[0x30040] == "Amegas PAL entry")

        let listing = FlowAnalyzer.analyze(image: image, project: project)

        // Phase 2: Semantic anchors across hardware categories & LVO calls
        let anchors = SemanticAnchorScanner.scan(image: image, project: project, listing: listing)
        let categories = Set(anchors.map(\.category))
        #expect(categories.contains(.irqDma))
        #expect(categories.contains(.collision))
        #expect(categories.contains(.input))
        #expect(categories.contains(.audio))
        #expect(categories.contains(.copper))
        #expect(categories.contains(.blitter))
        #expect(categories.contains(.osLvo))
        #expect(anchors.contains { $0.registerName == "INTREQR+1" || $0.registerName == "INTREQR" || $0.registerName == "DMACON" })

        // Phase 2: HWScan detects unresolved indirect $030794 jsr (a5)
        let hwBefore = HWScanAnalyzer.analyze(listing: listing, project: project)
        #expect(hwBefore.hardwareTouchingCount > 0)
        #expect(hwBefore.pureRAMCount > 0)
        #expect(hwBefore.entries.flatMap(\.unresolvedIndirects).contains(0x30794))

        // Resolving $030794 unlocks new handlers and preserves 100% bit-exact round-trip
        project.addIndirectTargets([0x30DCA, 0x316E6, 0x318FC, 0x319C0], at: 0x30794)
        let resolvedListing = FlowAnalyzer.analyze(image: image, project: project)
        let hwAfter = HWScanAnalyzer.analyze(listing: resolvedListing, project: project)
        #expect(!hwAfter.entries.flatMap(\.unresolvedIndirects).contains(0x30794))
        #expect(resolvedListing.instructions.count >= listing.instructions.count)

        if FileManager.default.isExecutableFile(atPath: RoundTripVerifier.defaultVasmPath) {
            let result = RoundTripVerifier.verify(image: image, project: project, listing: resolvedListing)
            #expect(result.matched, "pal.bin mismatch after resolving indirects: \(result.mismatches.first.map { "\($0)" } ?? result.vasmOutput)")
        }
    }

    @Test("levels_embedded.hunk parses via AmigaHunkLoader")
    func embeddedHunkFixture() throws {
        guard let root = Self.fixtureRoot() else { return }
        let url = root.appendingPathComponent("assets/raw/levels_embedded.hunk")
        let image = try TargetLoader.load(url: url, rawBaseAddress: 0x30000)
        #expect(image.kind == .hunk)
        let hunk = try #require(image.hunkInfo)
        #expect(hunk.segmentCount == 2)
    }

    @Test("build/state0 loads via BPStateLoader")
    func bpStateFixture() throws {
        guard let root = Self.fixtureRoot() else { return }
        let dir = root.appendingPathComponent("build/state0", isDirectory: true)
        let image = try TargetLoader.load(url: dir)
        #expect(image.kind == .bpstate)
        let bp = try #require(image.bpState)
        #expect(bp.chipRAMSize == 524_288)
        #expect(bp.customRegisters.count == 256)
        #expect(bp.pc == 0x30040)
        #expect(bp.sr == 0x2700)
        #expect(bp.addressRegisters[7] == 0xF000)

        // Phase 3: RAMDiffEngine pinpoints a simulated score mutation at $32D6C with pal.bin xrefs
        let palURL = root.appendingPathComponent("assets/raw/pal.bin")
        let palImg = try TargetLoader.load(url: palURL, rawBaseAddress: 0x30000, rawEntryPoints: [0x30040])
        let palProj = DisDeluxeProject.makeDefault(for: palImg)
        let palListing = FlowAnalyzer.analyze(image: palImg, project: palProj)

        var mutated = image.rawBytes
        mutated[0x32D6C] = 0x12
        mutated[0x32D6D] = 0x34
        let diff = RAMDiffEngine.diff(
            baseline: image.rawBytes,
            compare: mutated,
            baseAddress: 0,
            project: palProj,
            listing: palListing
        )
        #expect(diff.changedByteCount == 2)
        #expect(diff.runs.first?.address == 0x32D6C)
        #expect(!(diff.runs.first?.referencingCodeAddresses.isEmpty ?? true))
    }
}
