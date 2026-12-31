@testable import DisDeluxeCore
import Foundation
import Testing

@Suite("ADF Loader")
struct ADFLoaderTests {
    private func writeU32BE(_ value: UInt32, into data: inout Data, at offset: Int) {
        data[offset] = UInt8((value >> 24) & 0xFF)
        data[offset + 1] = UInt8((value >> 16) & 0xFF)
        data[offset + 2] = UInt8((value >> 8) & 0xFF)
        data[offset + 3] = UInt8(value & 0xFF)
    }

    @Test("Detects NDOS bootblock checksum, mirrored tracks, and embedded signatures")
    func ndosAndMirrors() throws {
        var adf = Data(count: ADFLoader.ddSize)
        adf[0] = 0x44; adf[1] = 0x4F; adf[2] = 0x53; adf[3] = 0x00 // DOS0
        adf[12] = 0x4E; adf[13] = 0x75 // RTS bootcode

        let checksum = ADFLoader.computeBootblockChecksum(adf)
        writeU32BE(checksum, into: &adf, at: 4)

        // Create two identical 8-track pseudo-random regions to test mirror detection
        var pattern = Data(count: 8 * ADFLoader.ddSectorsPerTrack * ADFLoader.sectorSize)
        var state: UInt32 = 0x1234_5678
        for i in 0..<pattern.count {
            state = state &* 1_664_525 &+ 1_013_904_223
            pattern[i] = UInt8((state >> 16) & 0xFF)
        }
        let bytesPerTrack = ADFLoader.ddSectorsPerTrack * ADFLoader.sectorSize
        adf.replaceSubrange((2 * bytesPerTrack)..<(2 * bytesPerTrack + pattern.count), with: pattern)
        adf.replaceSubrange((90 * bytesPerTrack)..<(90 * bytesPerTrack + pattern.count), with: pattern)

        // Embed an IFF FORM ILBM signature at track 1
        let iffOff = bytesPerTrack
        adf.replaceSubrange(iffOff..<(iffOff + 12), with: Array("FORM\0\0\0\u{14}ILBM".utf8))

        let image = try ADFLoader.load(data: adf, fileName: "test_ndos.adf")
        #expect(image.kind == .adf)
        let info = try #require(image.adfInfo)
        #expect(info.filesystemKind == .ndos)
        #expect(info.bootblock.isChecksumValid)
        #expect(info.bootblock.hasBootCode)
        #expect(info.mirroredRuns.count == 1)
        #expect(info.mirroredRuns[0].firstStartTrack == 2)
        #expect(info.mirroredRuns[0].secondStartTrack == 90)
        #expect(image.signatures.contains { $0.kind == .iffForm("ILBM") })

        let slice = try ADFLoader.extractTrackSlice(adfData: adf, startTrack: 2, trackCount: 2, loadAddress: 0x30000)
        #expect(slice.rawBytes.count == 2 * bytesPerTrack)
        #expect(slice.baseAddress == 0x30000)
    }

    @Test("Traverses OFS root block and extracts file payload")
    func ofsDirectoryAndExtract() throws {
        var adf = Data(count: ADFLoader.ddSize)
        adf[0] = 0x44; adf[1] = 0x4F; adf[2] = 0x53; adf[3] = 0x00
        writeU32BE(ADFLoader.computeBootblockChecksum(adf), into: &adf, at: 4)

        let rootSector = 880
        var root = Data(count: 512)
        writeU32BE(2, into: &root, at: 0) // T_HEADER
        writeU32BE(1, into: &root, at: 508) // ST_ROOT
        writeU32BE(881, into: &root, at: 24) // hash table[0] -> file header sector 881
        let volName = Array("TestDisk".utf8)
        root[0x1B0] = UInt8(volName.count)
        root.replaceSubrange(0x1B1..<(0x1B1 + volName.count), with: volName)
        writeU32BE(ADFLoader.computeBlockChecksum(root), into: &root, at: 20)
        adf.replaceSubrange((rootSector * 512)..<((rootSector + 1) * 512), with: root)

        let payload = Data("Hello Amiga OFS!".utf8)
        var fileHdr = Data(count: 512)
        writeU32BE(2, into: &fileHdr, at: 0) // T_HEADER
        writeU32BE(UInt32(bitPattern: -3), into: &fileHdr, at: 508) // ST_FILE
        writeU32BE(1, into: &fileHdr, at: 8) // highSeq = 1
        writeU32BE(882, into: &fileHdr, at: 0x134) // first data block
        writeU32BE(UInt32(payload.count), into: &fileHdr, at: 0x144)
        let fName = Array("hello.txt".utf8)
        fileHdr[0x1B0] = UInt8(fName.count)
        fileHdr.replaceSubrange(0x1B1..<(0x1B1 + fName.count), with: fName)
        writeU32BE(ADFLoader.computeBlockChecksum(fileHdr), into: &fileHdr, at: 20)
        adf.replaceSubrange((881 * 512)..<(882 * 512), with: fileHdr)

        var dataBlk = Data(count: 512)
        writeU32BE(8, into: &dataBlk, at: 0) // T_DATA
        writeU32BE(UInt32(payload.count), into: &dataBlk, at: 12)
        dataBlk.replaceSubrange(24..<(24 + payload.count), with: payload)
        adf.replaceSubrange((882 * 512)..<(883 * 512), with: dataBlk)

        let image = try ADFLoader.load(data: adf, fileName: "ofs.adf")
        let info = try #require(image.adfInfo)
        #expect(info.filesystemKind == .ofs)
        #expect(info.volumeName == "TestDisk")
        #expect(info.files.count == 1)
        let extracted = try ADFLoader.extractFile(adfData: adf, entry: info.files[0], isFFS: false)
        #expect(extracted == payload)
    }
}
