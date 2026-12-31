import Foundation

/// Pure Swift loader for uncompressed WinUAE / FS-UAE `.uss` (`ASF `) snapshots.
public enum UAESnapshotLoader {
    public static func isUAESnapshot(_ data: Data) -> Bool {
        guard data.count >= 16 else { return false }
        return BinaryRead.asciiString(data, at: 0, length: 4) == "ASF "
    }

    public static func load(
        data: Data,
        fileName: String,
        sourceURL: URL? = nil
    ) throws -> TargetImage {
        guard isUAESnapshot(data) else {
            throw TargetLoaderError.unsupportedFormat("Not a UAE snapshot (missing ASF magic).")
        }

        // Standard UAE ASF header: 4-byte magic ("ASF "), 4-byte version, 4-byte flags, null-terminated description...
        // Walk chunks starting after the top-level ASF header (skip 4-byte magic + 4-byte size + description or scan chunks).
        var chipRAM = Data()
        var customRegs: [UInt16] = []
        var dRegs = [UInt32](repeating: 0, count: 8)
        var aRegs = [UInt32](repeating: 0, count: 8)
        var pc: UInt32 = 0
        var sr: UInt16 = 0
        var sawCPU = false

        var offset = 4
        // In UAE ASF format: bytes 4..7 = version/total size BE, bytes 8..11 = flags BE.
        // We scan aligned chunk headers starting at offset 12 (or after embedded header chunk).
        if offset + 8 <= data.count {
            offset = 12
        }

        while offset + 8 <= data.count {
            guard let tag = BinaryRead.asciiString(data, at: offset, length: 4),
                  let chunkSize = BinaryRead.u32BE(data, at: offset + 4) else {
                break
            }
            let totalLen = Int(chunkSize)
            if totalLen < 8 || offset + totalLen > data.count {
                break
            }
            let payloadStart = offset + 8
            let payloadLen = totalLen - 8
            let payload = data.subdata(in: payloadStart..<(payloadStart + payloadLen))

            if tag == "END " {
                break
            } else if tag == "CRAM" {
                // First 4 bytes in CRAM chunk are typically flags/reserved when uncompressed, or raw Chip RAM.
                if payload.count >= 4, (payload.count & 0xFF) == 4 {
                    chipRAM = payload.subdata(in: 4..<payload.count)
                } else {
                    chipRAM = payload
                }
            } else if tag == "CPU ", payload.count >= 76 {
                sawCPU = true
                // Offset 0: version (4), 4..35: D0..D7, 36..67: A0..A7, 68..71: PC, 72..73: SR
                for i in 0..<8 {
                    dRegs[i] = BinaryRead.u32BE(payload, at: 4 + i * 4) ?? 0
                    aRegs[i] = BinaryRead.u32BE(payload, at: 36 + i * 4) ?? 0
                }
                pc = BinaryRead.u32BE(payload, at: 68) ?? 0
                sr = BinaryRead.u16BE(payload, at: 72) ?? 0
            } else if tag == "CHIP", payload.count >= 516 {
                customRegs.removeAll(keepingCapacity: true)
                let start = payload.count >= 516 ? 4 : 0
                var i = start
                while i + 2 <= payload.count && customRegs.count < 256 {
                    customRegs.append(BinaryRead.u16BE(payload, at: i) ?? 0)
                    i += 2
                }
            }

            offset += totalLen
            if (offset & 1) != 0 { offset += 1 }
        }

        if chipRAM.isEmpty {
            throw TargetLoaderError.corruptedData("UAE snapshot contains no CRAM chunk (compressed snapshots are not yet supported).")
        }

        let bp = BPStateSnapshot(
            dataRegisters: dRegs,
            addressRegisters: aRegs,
            sr: sr,
            pc: pc,
            otherStackPointer: nil,
            customRegisters: customRegs,
            chipRAMSize: chipRAM.count,
            extraStateLines: sawCPU ? ["source=uae-uss"] : ["source=uae-uss (no CPU chunk)"]
        )

        let seg = MemorySegment(
            id: "chip-ram",
            name: "Chip RAM",
            kind: .chipRAM,
            baseAddress: 0,
            fileOffset: 0,
            data: chipRAM
        )
        let entries = (pc > 0 && Int(pc) < chipRAM.count) ? [pc] : []

        return TargetImage(
            sourceURL: sourceURL,
            fileName: fileName,
            kind: .bpstate,
            rawBytes: chipRAM,
            baseAddress: 0,
            defaultEntryPoints: entries,
            segments: [seg],
            signatures: SignatureScanner.scan(chipRAM, baseAddress: 0),
            bpState: bp
        )
    }
}
