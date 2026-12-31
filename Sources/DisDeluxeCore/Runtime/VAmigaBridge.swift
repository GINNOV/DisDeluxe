import Darwin
import Foundation

public struct VAmigaServerConfig: Codable, Sendable, Equatable {
    public var remoteShellPort: Int
    public var rpcPort: Int
    public var prometheusPort: Int
    public var serialPort: Int
    public var configPath: String
    public var backupPath: String?
    public var autoConfigure: Bool

    public init(
        remoteShellPort: Int = 8080,
        rpcPort: Int = 8081,
        prometheusPort: Int = 8083,
        serialPort: Int = 8085,
        configPath: String = VAmigaServerConfig.defaultConfigPath,
        backupPath: String? = nil,
        autoConfigure: Bool = true
    ) {
        self.remoteShellPort = remoteShellPort
        self.rpcPort = rpcPort
        self.prometheusPort = prometheusPort
        self.serialPort = serialPort
        self.configPath = configPath
        self.backupPath = backupPath
        self.autoConfigure = autoConfigure
    }

    public static var defaultConfigPath: String {
        URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
            .appendingPathComponent("Library/Application Support/vAmiga/vAmiga.ini")
            .path
    }
}

public struct VAmigaConfigPatcher: Sendable {
    public init() {}

    public func apply(config: VAmigaServerConfig) throws -> VAmigaServerConfig {
        guard config.autoConfigure else { return config }
        let fm = FileManager.default
        let configURL = URL(fileURLWithPath: config.configPath)
        try fm.createDirectory(at: configURL.deletingLastPathComponent(), withIntermediateDirectories: true)

        if !fm.fileExists(atPath: config.configPath) {
            try "[SRV]\n".write(to: configURL, atomically: true, encoding: .utf8)
        }

        let original = try String(contentsOf: configURL, encoding: .utf8)
        let backupURL = configURL.deletingPathExtension()
            .appendingPathExtension("ini.DisDeluxeBackup.\(Self.timestampForFilename())")
        try original.write(to: backupURL, atomically: true, encoding: .utf8)

        let patched = patchServerSection(in: original, config: config)
        try patched.write(to: configURL, atomically: true, encoding: .utf8)

        var updated = config
        updated.backupPath = backupURL.path
        return updated
    }

    public func restore(config: VAmigaServerConfig) throws {
        guard let backupPath = config.backupPath else { return }
        let fm = FileManager.default
        guard fm.fileExists(atPath: backupPath) else { return }
        let original = try String(contentsOfFile: backupPath, encoding: .utf8)
        try original.write(toFile: config.configPath, atomically: true, encoding: .utf8)
        try fm.removeItem(atPath: backupPath)
    }

    private func patchServerSection(in text: String, config: VAmigaServerConfig) -> String {
        let normalized = text.replacingOccurrences(of: "\r\n", with: "\n")
        var lines = normalized.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        let serverKeys: [String: String] = [
            "AUTORUN0": "1", "AUTORUN1": "1", "AUTORUN3": "1", "AUTORUN4": "1",
            "PORT0": "\(config.remoteShellPort)",
            "PORT1": "\(config.rpcPort)",
            "PORT3": "\(config.prometheusPort)",
            "PORT4": "\(config.serialPort)",
            "PROTOCOL0": "0", "PROTOCOL1": "0", "PROTOCOL3": "0", "PROTOCOL4": "0",
            "VERBOSE0": "1", "VERBOSE1": "1", "VERBOSE3": "1", "VERBOSE4": "1"
        ]

        guard let sectionStart = lines.firstIndex(where: { $0.trimmingCharacters(in: .whitespaces) == "[SRV]" }) else {
            if !lines.isEmpty && lines.last != "" {
                lines.append("")
            }
            lines.append("[SRV]")
            lines.append(contentsOf: serverKeys.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" })
            return lines.joined(separator: "\n") + "\n"
        }

        let nextSection = lines[(sectionStart + 1)...].firstIndex { line in
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            return trimmed.hasPrefix("[") && trimmed.hasSuffix("]")
        } ?? lines.endIndex

        var existingKeys = Set<String>()
        for index in (sectionStart + 1)..<nextSection {
            let trimmed = lines[index].trimmingCharacters(in: .whitespaces)
            guard let eq = trimmed.firstIndex(of: "=") else { continue }
            let key = String(trimmed[..<eq])
            if let value = serverKeys[key] {
                lines[index] = "\(key)=\(value)"
                existingKeys.insert(key)
            }
        }

        let missing = serverKeys
            .filter { !existingKeys.contains($0.key) }
            .sorted { $0.key < $1.key }
            .map { "\($0.key)=\($0.value)" }
        lines.insert(contentsOf: missing, at: nextSection)
        return lines.joined(separator: "\n") + "\n"
    }

    private static func timestampForFilename() -> String {
        let formatter = DateFormatter()
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyyyMMddHHmmss"
        return formatter.string(from: Date())
    }
}

public enum VAmigaBridgeError: LocalizedError, Sendable {
    case connectionFailed(String)
    case invalidResponse(String)
    case timeout(String)

    public var errorDescription: String? {
        switch self {
        case .connectionFailed(let msg): msg
        case .invalidResponse(let msg): msg
        case .timeout(let msg): msg
        }
    }
}

public struct VAmigaRPCResponse: Codable, Sendable, Equatable {
    public let result: String?
    public let errorMessage: String?
    public let id: Int?

    public init(result: String?, errorMessage: String?, id: Int?) {
        self.result = result
        self.errorMessage = errorMessage
        self.id = id
    }
}

public protocol VAmigaTransport: Sendable {
    func sendLine(_ line: String) throws -> String
}

/// Warning-free POSIX TCP line transport with SO_SNDTIMEO / SO_RCVTIMEO timeouts.
public struct VAmigaTCPTransport: VAmigaTransport {
    public let host: String
    public let port: Int
    public let timeoutSeconds: Double

    public init(host: String = "127.0.0.1", port: Int = 8081, timeoutSeconds: Double = 3.0) {
        self.host = host
        self.port = port
        self.timeoutSeconds = timeoutSeconds
    }

    public func sendLine(_ line: String) throws -> String {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM

        var infoPtr: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host, String(port), &hints, &infoPtr)
        guard status == 0, let firstInfo = infoPtr else {
            throw VAmigaBridgeError.connectionFailed("Cannot resolve \(host):\(port)")
        }
        defer { freeaddrinfo(firstInfo) }

        var fd: Int32 = -1
        var cursor: UnsafeMutablePointer<addrinfo>? = firstInfo
        while let info = cursor {
            let candidate = Darwin.socket(info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
            if candidate >= 0 {
                var tv = timeval(
                    tv_sec: Int(timeoutSeconds),
                    tv_usec: __darwin_suseconds_t((timeoutSeconds - floor(timeoutSeconds)) * 1_000_000)
                )
                withUnsafeBytes(of: &tv) { raw in
                    _ = setsockopt(candidate, SOL_SOCKET, SO_RCVTIMEO, raw.baseAddress, socklen_t(raw.count))
                    _ = setsockopt(candidate, SOL_SOCKET, SO_SNDTIMEO, raw.baseAddress, socklen_t(raw.count))
                }
                if Darwin.connect(candidate, info.pointee.ai_addr, info.pointee.ai_addrlen) == 0 {
                    fd = candidate
                    break
                }
                Darwin.close(candidate)
            }
            cursor = info.pointee.ai_next
        }

        guard fd >= 0 else {
            throw VAmigaBridgeError.connectionFailed("Unable to connect to vAmiga RPC server at \(host):\(port)")
        }
        defer { Darwin.close(fd) }

        let payload = Array((line.hasSuffix("\n") ? line : line + "\n").utf8)
        var totalSent = 0
        while totalSent < payload.count {
            let sent = payload.withUnsafeBytes { raw in
                Darwin.send(fd, raw.baseAddress!.advanced(by: totalSent), payload.count - totalSent, 0)
            }
            if sent <= 0 {
                throw VAmigaBridgeError.connectionFailed("Failed sending RPC request to \(host):\(port)")
            }
            totalSent += sent
        }

        var response = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            let received = buffer.withUnsafeMutableBytes { raw in
                Darwin.recv(fd, raw.baseAddress!, raw.count, 0)
            }
            if received > 0 {
                response.append(contentsOf: buffer.prefix(received))
                if let text = String(data: response, encoding: .utf8),
                   (try? JSONSerialization.jsonObject(with: Data(text.utf8))) != nil {
                    return text.trimmingCharacters(in: .whitespacesAndNewlines)
                }
            } else if received == 0 {
                break
            } else {
                if errno == EAGAIN || errno == EWOULDBLOCK {
                    throw VAmigaBridgeError.timeout("Timed out waiting for vAmiga RPC response from \(host):\(port)")
                }
                throw VAmigaBridgeError.connectionFailed("Error reading vAmiga RPC response: errno \(errno)")
            }
        }

        guard let text = String(data: response, encoding: .utf8), !text.isEmpty else {
            throw VAmigaBridgeError.invalidResponse("Empty response from vAmiga RPC server")
        }
        return text.trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

public final class VAmigaRPCClient: Sendable {
    public let host: String
    public let port: Int
    private let transport: any VAmigaTransport

    public init(host: String = "127.0.0.1", port: Int = 8081, timeoutSeconds: Double = 3.0) {
        self.host = host
        self.port = port
        self.transport = VAmigaTCPTransport(host: host, port: port, timeoutSeconds: timeoutSeconds)
    }

    public init(host: String = "127.0.0.1", port: Int = 8081, transport: any VAmigaTransport) {
        self.host = host
        self.port = port
        self.transport = transport
    }

    public static func makeRequest(command: String, id: Int) throws -> String {
        let payload: [String: Any] = [
            "jsonrpc": "2.0",
            "method": "retroshell",
            "params": command,
            "id": id
        ]
        let data = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
        return String(data: data, encoding: .utf8) ?? ""
    }

    public static func parseResponse(_ text: String) throws -> VAmigaRPCResponse {
        guard let json = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any] else {
            throw VAmigaBridgeError.invalidResponse("Invalid JSON-RPC response: \(text)")
        }
        let id = json["id"] as? Int
        if let result = json["result"] as? String {
            return VAmigaRPCResponse(result: result, errorMessage: nil, id: id)
        }
        if let error = json["error"] as? [String: Any] {
            return VAmigaRPCResponse(result: nil, errorMessage: error["message"] as? String ?? "\(error)", id: id)
        }
        return VAmigaRPCResponse(result: nil, errorMessage: "RPC response missing result and error", id: id)
    }

    public func send(command: String, id: Int) throws -> VAmigaRPCResponse {
        let request = try Self.makeRequest(command: command, id: id)
        let raw = try transport.sendLine(request)
        return try Self.parseResponse(raw)
    }

    public func probe() -> Bool {
        (try? send(command: "server", id: 0)) != nil
    }
}

public struct VAmigaCPURegisters: Codable, Sendable, Equatable {
    public var pc: UInt32
    public var sr: UInt16
    public var dataRegisters: [UInt32]
    public var addressRegisters: [UInt32]
    public var usp: UInt32?
    public var ssp: UInt32?

    public init(
        pc: UInt32 = 0,
        sr: UInt16 = 0,
        dataRegisters: [UInt32] = Array(repeating: 0, count: 8),
        addressRegisters: [UInt32] = Array(repeating: 0, count: 8),
        usp: UInt32? = nil,
        ssp: UInt32? = nil
    ) {
        self.pc = pc
        self.sr = sr
        self.dataRegisters = dataRegisters
        self.addressRegisters = addressRegisters
        self.usp = usp
        self.ssp = ssp
    }
}

public enum VAmigaOutputParser {
    public static func parseCPURegisters(from text: String) -> VAmigaCPURegisters? {
        var regs = VAmigaCPURegisters()
        var foundAny = false

        let pattern = try? NSRegularExpression(pattern: #"\b(PC|SR|USP|SSP|D[0-7]|A[0-7])\s*[:=]\s*\$?([0-9A-Fa-f]{1,8})\b"#)
        let ns = text as NSString
        if let matches = pattern?.matches(in: text, range: NSRange(location: 0, length: ns.length)) {
            for match in matches {
                let key = ns.substring(with: match.range(at: 1)).uppercased()
                let hexStr = ns.substring(with: match.range(at: 2))
                guard let value = UInt32(hexStr, radix: 16) else { continue }
                foundAny = true
                if key == "PC" {
                    regs.pc = value
                } else if key == "SR" {
                    regs.sr = UInt16(value & 0xFFFF)
                } else if key == "USP" {
                    regs.usp = value
                } else if key == "SSP" {
                    regs.ssp = value
                } else if key.hasPrefix("D"), let idx = Int(key.dropFirst()), idx < 8 {
                    regs.dataRegisters[idx] = value
                } else if key.hasPrefix("A"), let idx = Int(key.dropFirst()), idx < 8 {
                    regs.addressRegisters[idx] = value
                }
            }
        }
        return foundAny ? regs : nil
    }

    /// Parses classic hex dump lines like `00030040: 61 00 22 aa 70 05 ...` into contiguous bytes.
    public static func parseHexDump(from text: String) -> Data {
        var bytes = Data()
        for line in text.split(whereSeparator: \.isNewline) {
            let s = String(line).trimmingCharacters(in: .whitespaces)
            guard let colonIdx = s.firstIndex(of: ":") else { continue }
            let prefix = s[..<colonIdx].trimmingCharacters(in: .whitespaces).replacingOccurrences(of: "$", with: "")
            guard UInt32(prefix, radix: 16) != nil else { continue }
            let afterColon = s[s.index(after: colonIdx)...]
            for token in afterColon.split(whereSeparator: \.isWhitespace) {
                let tok = String(token)
                if tok.count == 2, let b = UInt8(tok, radix: 16) {
                    bytes.append(b)
                } else if tok.count == 4, let w = UInt16(tok, radix: 16) {
                    bytes.append(UInt8(w >> 8))
                    bytes.append(UInt8(w & 0xFF))
                } else {
                    break
                }
            }
        }
        return bytes
    }
}

public struct VAmigaCommandRecord: Identifiable, Codable, Sendable, Equatable {
    public let id: Int
    public let command: String
    public let response: String
    public let error: String?
    public let durationMs: Int
    public let timestamp: String

    public init(id: Int, command: String, response: String, error: String?, durationMs: Int, timestamp: String) {
        self.id = id
        self.command = command
        self.response = response
        self.error = error
        self.durationMs = durationMs
        self.timestamp = timestamp
    }
}

public struct VAmigaProbeResult: Codable, Sendable {
    public let connected: Bool
    public let commands: [VAmigaCommandRecord]
    public let parsedCPU: VAmigaCPURegisters?
    public let errors: [String]
}

public enum VAmigaProbeRunner {
    public static func run(commands: [String], client: VAmigaRPCClient) -> VAmigaProbeResult {
        var records: [VAmigaCommandRecord] = []
        var errors: [String] = []
        var cpu: VAmigaCPURegisters?
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]

        var connected = false
        for (idx, cmd) in commands.enumerated() {
            let started = Date()
            do {
                let resp = try client.send(command: cmd, id: idx + 1)
                connected = true
                let dur = Int(Date().timeIntervalSince(started) * 1000)
                let text = resp.result ?? ""
                if let err = resp.errorMessage {
                    errors.append("\(cmd): \(err)")
                } else if cpu == nil, let parsed = VAmigaOutputParser.parseCPURegisters(from: text) {
                    cpu = parsed
                }
                records.append(VAmigaCommandRecord(
                    id: idx + 1,
                    command: cmd,
                    response: text,
                    error: resp.errorMessage,
                    durationMs: dur,
                    timestamp: formatter.string(from: started)
                ))
            } catch {
                errors.append(error.localizedDescription)
                records.append(VAmigaCommandRecord(
                    id: idx + 1,
                    command: cmd,
                    response: "",
                    error: error.localizedDescription,
                    durationMs: Int(Date().timeIntervalSince(started) * 1000),
                    timestamp: formatter.string(from: started)
                ))
                if !connected {
                    break
                }
            }
        }

        return VAmigaProbeResult(
            connected: connected,
            commands: records,
            parsedCPU: cpu,
            errors: errors
        )
    }
}

public enum BPStateWriter {
    public static func write(
        chipRAM: Data,
        customRegisters: [UInt16] = Array(repeating: 0, count: 256),
        cpu: VAmigaCPURegisters,
        to directoryURL: URL
    ) throws {
        try FileManager.default.createDirectory(at: directoryURL, withIntermediateDirectories: true)
        try chipRAM.write(to: directoryURL.appendingPathComponent("chip.bin"), options: .atomic)

        var creg = Data(capacity: customRegisters.count * 2)
        for word in customRegisters {
            creg.append(UInt8((word >> 8) & 0xFF))
            creg.append(UInt8(word & 0xFF))
        }
        try creg.write(to: directoryURL.appendingPathComponent("creg.bin"), options: .atomic)

        let dLine = cpu.dataRegisters.prefix(8).map { String(format: "%x", $0) }.joined(separator: " ")
        let aLine = cpu.addressRegisters.prefix(8).map { String(format: "%x", $0) }.joined(separator: " ")
        let srLine = String(format: "%x 0 0 %x", cpu.sr, cpu.pc)
        var lines = [dLine, aLine, srLine, "0 0 0 0 0 0 0"]
        if let usp = cpu.usp {
            lines.append(String(format: "@sp %x", usp))
        }
        let stateText = lines.joined(separator: "\n") + "\n"
        try stateText.write(to: directoryURL.appendingPathComponent("state.txt"), atomically: true, encoding: .utf8)
    }
}
