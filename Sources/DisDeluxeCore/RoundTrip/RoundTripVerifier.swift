import Foundation

public struct ByteMismatch: Identifiable, Hashable, Codable, Sendable {
    public let offset: Int
    public let address: UInt32
    public let expected: UInt8
    public let actual: UInt8?
    public let sourceLine: Int?
    public let sourceText: String?

    public var id: Int { offset }
}

public struct RoundTripResult: Codable, Sendable {
    public let matched: Bool
    public let originalByteCount: Int
    public let reassembledByteCount: Int
    public let originalSHA256: String
    public let reassembledSHA256: String
    public let mismatchCount: Int
    public let mismatches: [ByteMismatch]
    public let vasmExitCode: Int32
    public let vasmOutput: String
    public let durationMs: Int

    public init(
        matched: Bool,
        originalByteCount: Int,
        reassembledByteCount: Int,
        originalSHA256: String,
        reassembledSHA256: String,
        mismatchCount: Int,
        mismatches: [ByteMismatch],
        vasmExitCode: Int32,
        vasmOutput: String,
        durationMs: Int
    ) {
        self.matched = matched
        self.originalByteCount = originalByteCount
        self.reassembledByteCount = reassembledByteCount
        self.originalSHA256 = originalSHA256
        self.reassembledSHA256 = reassembledSHA256
        self.mismatchCount = mismatchCount
        self.mismatches = mismatches
        self.vasmExitCode = vasmExitCode
        self.vasmOutput = vasmOutput
        self.durationMs = durationMs
    }
}

public enum RoundTripVerifier {
    public static let defaultVasmPath = "/usr/local/bin/vasmm68k_mot"

    public static func detectVasmVersion(vasmPath: String = defaultVasmPath) -> String? {
        guard FileManager.default.isExecutableFile(atPath: vasmPath) else { return nil }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: vasmPath)
        proc.arguments = ["-v"]
        proc.standardInput = FileHandle.nullDevice
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe
        do {
            try proc.run()
            proc.waitUntilExit()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            let text = String(data: data, encoding: .utf8) ?? ""
            return text.split(whereSeparator: \.isNewline).first.map(String.init)
        } catch {
            return nil
        }
    }

    public static func verify(
        image: TargetImage,
        project: DisDeluxeProject,
        listing: DisassemblyListing,
        vasmPath: String = defaultVasmPath,
        maxMismatches: Int = 64
    ) -> RoundTripResult {
        let start = Date()
        let emitted = AssemblyEmitter.emit(image: image, project: project, listing: listing)
        let expected = image.roundTripReferenceBytes
        let expectedSHA = TargetImage.sha256Hex(expected)

        guard FileManager.default.isExecutableFile(atPath: vasmPath) else {
            return RoundTripResult(
                matched: false,
                originalByteCount: expected.count,
                reassembledByteCount: 0,
                originalSHA256: expectedSHA,
                reassembledSHA256: "",
                mismatchCount: expected.count,
                mismatches: [],
                vasmExitCode: -1,
                vasmOutput: "vasmm68k_mot not found at \(vasmPath)",
                durationMs: elapsedMs(since: start)
            )
        }

        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("disdeluxe-verify-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        do {
            try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        } catch {
            return RoundTripResult(
                matched: false,
                originalByteCount: expected.count,
                reassembledByteCount: 0,
                originalSHA256: expectedSHA,
                reassembledSHA256: "",
                mismatchCount: expected.count,
                mismatches: [],
                vasmExitCode: -1,
                vasmOutput: "Failed to create temp directory: \(error.localizedDescription)",
                durationMs: elapsedMs(since: start)
            )
        }

        let srcURL = tmpDir.appendingPathComponent("roundtrip.asm")
        let outURL = tmpDir.appendingPathComponent("roundtrip.out")
        do {
            try emitted.source.write(to: srcURL, atomically: true, encoding: .utf8)
        } catch {
            return RoundTripResult(
                matched: false,
                originalByteCount: expected.count,
                reassembledByteCount: 0,
                originalSHA256: expectedSHA,
                reassembledSHA256: "",
                mismatchCount: expected.count,
                mismatches: [],
                vasmExitCode: -1,
                vasmOutput: "Failed to write emitted assembly: \(error.localizedDescription)",
                durationMs: elapsedMs(since: start)
            )
        }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: vasmPath)
        var args = ["-no-opt", "-quiet"]
        if image.kind == .hunk {
            args.append(contentsOf: ["-Fhunkexe", "-nosym"])
        } else {
            args.append("-Fbin")
        }
        args.append(contentsOf: ["-o", outURL.path, srcURL.path])
        proc.arguments = args
        proc.standardInput = FileHandle.nullDevice

        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        do {
            try proc.run()
            proc.waitUntilExit()
        } catch {
            return RoundTripResult(
                matched: false,
                originalByteCount: expected.count,
                reassembledByteCount: 0,
                originalSHA256: expectedSHA,
                reassembledSHA256: "",
                mismatchCount: expected.count,
                mismatches: [],
                vasmExitCode: -1,
                vasmOutput: "Failed to launch vasm: \(error.localizedDescription)",
                durationMs: elapsedMs(since: start)
            )
        }

        let stdoutText = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        let stderrText = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        let combined = [stdoutText, stderrText]
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            .joined(separator: "\n")

        guard proc.terminationStatus == 0,
              let actual = try? Data(contentsOf: outURL) else {
            return RoundTripResult(
                matched: false,
                originalByteCount: expected.count,
                reassembledByteCount: 0,
                originalSHA256: expectedSHA,
                reassembledSHA256: "",
                mismatchCount: expected.count,
                mismatches: [],
                vasmExitCode: proc.terminationStatus,
                vasmOutput: combined.isEmpty ? "vasm exited with status \(proc.terminationStatus)" : combined,
                durationMs: elapsedMs(since: start)
            )
        }

        let actualSHA = TargetImage.sha256Hex(actual)
        if expected == actual {
            return RoundTripResult(
                matched: true,
                originalByteCount: expected.count,
                reassembledByteCount: actual.count,
                originalSHA256: expectedSHA,
                reassembledSHA256: actualSHA,
                mismatchCount: 0,
                mismatches: [],
                vasmExitCode: 0,
                vasmOutput: combined,
                durationMs: elapsedMs(since: start)
            )
        }

        // Compute byte-level mismatches mapped back to emitted source lines
        let sourceLines = emitted.source.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).map(String.init)
        let sortedAddrLines = emitted.addressToLine.sorted { $0.key < $1.key }

        func findSourceLine(for address: UInt32) -> (Int?, String?) {
            var bestLine: Int?
            for (a, l) in sortedAddrLines {
                if a <= address {
                    bestLine = l
                } else {
                    break
                }
            }
            guard let line = bestLine, line >= 1, line <= sourceLines.count else {
                return (nil, nil)
            }
            return (line, sourceLines[line - 1])
        }

        var mismatches: [ByteMismatch] = []
        var totalDiffs = 0
        let maxCount = max(expected.count, actual.count)
        for off in 0..<maxCount {
            let expByte: UInt8 = off < expected.count ? expected[expected.startIndex + off] : 0
            let actByte: UInt8? = off < actual.count ? actual[actual.startIndex + off] : nil
            if off >= expected.count || actByte != expByte {
                totalDiffs += 1
                if mismatches.count < maxMismatches {
                    let addr = image.baseAddress &+ UInt32(off)
                    let (line, text) = findSourceLine(for: addr)
                    mismatches.append(ByteMismatch(
                        offset: off,
                        address: addr,
                        expected: expByte,
                        actual: actByte,
                        sourceLine: line,
                        sourceText: text
                    ))
                }
            }
        }

        return RoundTripResult(
            matched: false,
            originalByteCount: expected.count,
            reassembledByteCount: actual.count,
            originalSHA256: expectedSHA,
            reassembledSHA256: actualSHA,
            mismatchCount: totalDiffs,
            mismatches: mismatches,
            vasmExitCode: 0,
            vasmOutput: combined,
            durationMs: elapsedMs(since: start)
        )
    }

    private static func elapsedMs(since start: Date) -> Int {
        Int(Date().timeIntervalSince(start) * 1000)
    }
}
