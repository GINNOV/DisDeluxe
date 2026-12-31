@testable import DisDeluxeCore
import Foundation
import Testing

@Suite("AmigaDOS Hunk Loader")
struct AmigaHunkLoaderTests {
    private func appendU32(_ v: UInt32, to data: inout Data) {
        data.append(UInt8((v >> 24) & 0xFF))
        data.append(UInt8((v >> 16) & 0xFF))
        data.append(UInt8((v >> 8) & 0xFF))
        data.append(UInt8(v & 0xFF))
    }

    @Test("Parses CODE, DATA, BSS, RELOC32, and SYMBOL hunks and relocates addresses")
    func parsesMultiHunk() throws {
        var hunk = Data()
        appendU32(0x03F3, to: &hunk) // HUNK_HEADER
        appendU32(0, to: &hunk)      // no resident libs
        appendU32(3, to: &hunk)      // table size
        appendU32(0, to: &hunk)      // first hunk
        appendU32(2, to: &hunk)      // last hunk
        appendU32(2, to: &hunk)      // hunk 0 size: 8 bytes
        appendU32(1, to: &hunk)      // hunk 1 size: 4 bytes
        appendU32(4, to: &hunk)      // hunk 2 BSS: 16 bytes

        // HUNK_CODE (8 bytes: lea 0.l,a0 -> 41f9 0000 0000; rts -> 4e75)
        appendU32(0x03E9, to: &hunk)
        appendU32(2, to: &hunk)
        hunk.append(contentsOf: [0x41, 0xF9, 0x00, 0x00, 0x00, 0x00, 0x4E, 0x75])

        // HUNK_RELOC32: 1 entry targeting hunk 1 at offset 2
        appendU32(0x03EC, to: &hunk)
        appendU32(1, to: &hunk)
        appendU32(1, to: &hunk)
        appendU32(2, to: &hunk)
        appendU32(0, to: &hunk)

        // HUNK_SYMBOL: "main" @ 0
        appendU32(0x03F0, to: &hunk)
        appendU32(1, to: &hunk)
        hunk.append(contentsOf: Array("main".utf8))
        appendU32(0, to: &hunk)
        appendU32(0, to: &hunk)
        appendU32(0x03F2, to: &hunk) // HUNK_END

        // HUNK_DATA (4 bytes)
        appendU32(0x03EA, to: &hunk)
        appendU32(1, to: &hunk)
        appendU32(0xDEAD_BEEF, to: &hunk)
        appendU32(0x03F2, to: &hunk)

        // HUNK_BSS (16 bytes)
        appendU32(0x03EB, to: &hunk)
        appendU32(4, to: &hunk)
        appendU32(0x03F2, to: &hunk)

        #expect(AmigaHunkLoader.isHunkFile(hunk))
        let image = try AmigaHunkLoader.load(data: hunk, fileName: "demo.exe", baseAddress: 0x10000)
        let info = try #require(image.hunkInfo)
        #expect(info.segmentCount == 3)
        #expect(info.relocations.count == 1)
        #expect(info.symbols.first?.name == "main")
        // Verify RELOC32 patched offset 2 in hunk 0 to point to hunk 1 ($10008)
        #expect(image.readUInt32(atAddress: 0x10002) == 0x10008)
    }
}
