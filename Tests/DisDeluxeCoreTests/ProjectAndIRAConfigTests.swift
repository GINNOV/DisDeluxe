@testable import DisDeluxeCore
import Foundation
import Testing

@Suite("Project Config & IRA .cnf")
struct ProjectAndIRAConfigTests {
    @Test("Reclassifying Code -> Data -> Code never loses labels or comments")
    func nonDestructiveReclassification() {
        var bytes = Data([0x4E, 0x71, 0x4E, 0x71, 0x4E, 0x75, 0x00, 0x00])
        bytes.append(contentsOf: [0x11, 0x22, 0x33, 0x44])
        let image = RawBinaryLoader.load(data: bytes, fileName: "sample.bin", baseAddress: 0x30000)
        var project = DisDeluxeProject.makeDefault(for: image)
        project.setLabel("my_entry", at: 0x30000)
        project.setLabel("inner_lbl", at: 0x30002)
        project.setComment("keep me", at: 0x30002)
        project.setBanner("Header banner", at: 0x30000)

        project.reclassify(range: 0x30000..<0x30008, to: .dataWord)
        #expect(project.labels[0x30000] == "my_entry")
        #expect(project.labels[0x30002] == "inner_lbl")
        #expect(project.comments[0x30002] == "keep me")
        #expect(project.banners[0x30000] == "Header banner")

        let dataListing = FlowAnalyzer.analyze(image: image, project: project)
        #expect(dataListing.instructions.isEmpty)

        project.reclassify(range: 0x30000..<0x30006, to: .code)
        #expect(project.labels[0x30002] == "inner_lbl")
        #expect(project.comments[0x30002] == "keep me")
        let codeListing = FlowAnalyzer.analyze(image: image, project: project)
        #expect(codeListing.instructions[0x30000] != nil)
        #expect(codeListing.instructions[0x30002] != nil)
    }

    @Test("Round-trips IRA .cnf directives and .disdeluxe bundle persistence")
    func iraConfigAndBundleRoundTrip() throws {
        let inputCNF = """
        MACHINE 68000
        OFFSET $30000
        ENTRY $30040
        EQU DMACON $dff096
        CODE $30040 - $30100
        TEXT $30100 - $30120
        DATA $30120 - $30200
        JMPW $30200 $30208 $30200
        LABEL $30040 game_main
        BANNER $30040 Main loop entry
        COMMENT $30040 Disables interrupts
        END
        """

        var project = DisDeluxeProject(
            targetFileName: "pal.bin",
            targetSHA256: "abc",
            targetKind: .raw,
            baseAddress: 0,
            entryPoints: []
        )
        IRAConfigCodec.parse(inputCNF, into: &project)
        #expect(project.baseAddress == 0x30000)
        #expect(project.entryPoints == [0x30040])
        #expect(project.labels[0x30040] == "game_main")
        #expect(project.comments[0x30040] == "Disables interrupts")
        #expect(project.banners[0x30040] == "Main loop entry")
        #expect(project.jumpTables.count == 1)
        #expect(project.jumpTables[0].count == 4)
        #expect(project.equs.first?.name == "DMACON")

        let emitted = IRAConfigCodec.emit(project)
        var reparsed = DisDeluxeProject(
            targetFileName: "pal.bin",
            targetSHA256: "abc",
            targetKind: .raw,
            baseAddress: 0,
            entryPoints: []
        )
        IRAConfigCodec.parse(emitted, into: &reparsed)
        #expect(reparsed.labels == project.labels)
        #expect(reparsed.comments == project.comments)
        #expect(reparsed.entryPoints == project.entryPoints)
        #expect(reparsed.jumpTables == project.jumpTables)

        let tmpBundle = FileManager.default.temporaryDirectory
            .appendingPathComponent("disdeluxe-proj-\(UUID().uuidString).disdeluxe", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpBundle) }
        try project.save(to: tmpBundle)
        let loaded = try DisDeluxeProject.load(from: tmpBundle)
        #expect(loaded == project)
    }
}
