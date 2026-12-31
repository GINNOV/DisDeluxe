import DisDeluxeCore
import Foundation
import Observation

enum CanvasTab: String, CaseIterable, Identifiable {
    case disassembly = "Disasm"
    case hex = "Hex"
    case copper = "Copper"
    case callGraph = "Call Graph"
    case ramDiff = "RAM Diff"
    case entropy = "Entropy"

    var id: String { rawValue }
}

enum DrawerTab: String, CaseIterable, Identifiable {
    case roundTrip = "Round-Trip Diff"
    case issues = "Issues"
    case vamiga = "vAmiga"

    var id: String { rawValue }
}

enum RoundTripState {
    case idle
    case verifying
    case matched(RoundTripResult)
    case failed(RoundTripResult)
}

@Observable
@MainActor
final class WorkbenchStore {
    var target: TargetImage?
    var project: DisDeluxeProject?
    var projectURL: URL?
    var listing: DisassemblyListing?
    var anchors: [SemanticAnchor] = []
    var hwScan: HWScanReport?
    var copperLists: [CopperListReport] = []
    var selectedHWTagFilter: HardwareTag? = nil
    var selectedPureRAMOnly: Bool = false
    var focusedCallGraphAddress: UInt32? = nil
    var selectedAddress: UInt32?
    var searchText: String = ""

    // Phase 3: RAM Diff & live vAmiga RPC bridge
    var baselineRAMURL: URL?
    var compareRAMURL: URL?
    var ramDiffReport: RAMDiffReport?
    var vAmigaHost: String = "127.0.0.1"
    var vAmigaPort: Int = 8081 {
        didSet { UserDefaults.standard.set(vAmigaPort, forKey: "vAmigaPort") }
    }
    var vAmigaConnected: Bool = false
    var vAmigaBusy: Bool = false
    var vAmigaRecords: [VAmigaCommandRecord] = []
    var vAmigaCPU: VAmigaCPURegisters?
    var vAmigaPatchedConfig: VAmigaServerConfig?
    var vAmigaNextID: Int = 1

    // Phase 4: Suite handoff status
    var handoffStatusMessage: String?
    var activeCanvasTab: CanvasTab = .disassembly
    var activeDrawerTab: DrawerTab = .roundTrip
    var showBottomDrawer: Bool = false
    var showSettingsSheet: Bool = false
    var pendingRawURL: URL?
    var errorMessage: String?

    var roundTripState: RoundTripState = .idle
    var vasmPath: String = RoundTripVerifier.defaultVasmPath {
        didSet {
            UserDefaults.standard.set(vasmPath, forKey: "vasmPath")
        }
    }
    var vasmVersionText: String = ""

    private var backStack: [UInt32] = []
    private var forwardStack: [UInt32] = []

    init() {
        if let saved = UserDefaults.standard.string(forKey: "vasmPath"), !saved.isEmpty {
            vasmPath = saved
        }
        let savedPort = UserDefaults.standard.integer(forKey: "vAmigaPort")
        if savedPort > 0 && savedPort <= 65535 {
            vAmigaPort = savedPort
        }
        refreshVasmVersion()
    }

    var canGoBack: Bool { !backStack.isEmpty }
    var canGoForward: Bool { !forwardStack.isEmpty }

    var filteredRows: [ListingRow] {
        guard let listing else { return [] }
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !query.isEmpty else { return listing.rows }
        return listing.rows.filter { row in
            if String(format: "$%06x", row.address).contains(query) { return true }
            if let comment = row.comment?.lowercased(), comment.contains(query) { return true }
            switch row.kind {
            case .banner(let b): return b.lowercased().contains(query)
            case .label(let l): return l.lowercased().contains(query)
            case .instruction(let op, let ops, let hw, _):
                return op.lowercased().contains(query)
                    || ops.lowercased().contains(query)
                    || (hw?.lowercased().contains(query) ?? false)
            case .dataLine(let dir, let vals, let ascii):
                return dir.contains(query) || vals.contains(query) || ascii.lowercased().contains(query)
            case .textLine(let t): return t.lowercased().contains(query)
            case .copperLine(let m, let d, _): return m.lowercased().contains(query) || d.lowercased().contains(query)
            }
        }
    }

    func refreshVasmVersion() {
        let path = vasmPath
        Task.detached {
            let detected = RoundTripVerifier.detectVasmVersion(vasmPath: path)
            await MainActor.run {
                self.vasmVersionText = detected ?? "Not found at \(path)"
            }
        }
    }

    func handleOpenURL(_ url: URL) {
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir) else {
            errorMessage = "File not found: \(url.lastPathComponent)"
            return
        }
        let ext = url.pathExtension.lowercased()
        if ext == "disdeluxe" {
            openProject(from: url)
            return
        }
        if isDir.boolValue {
            loadTarget(url: url, baseAddress: 0, entryPoints: nil)
            return
        }
        if ext == "bin" || ext == "raw" || ext == "img" {
            pendingRawURL = url
            return
        }
        loadTarget(url: url, baseAddress: 0x0003_0000, entryPoints: nil)
    }

    func loadTarget(url: URL, baseAddress: UInt32, entryPoints: [UInt32]?) {
        do {
            let image = try TargetLoader.load(
                url: url,
                rawBaseAddress: baseAddress,
                rawEntryPoints: entryPoints
            )
            self.target = image
            self.project = DisDeluxeProject.makeDefault(for: image)
            self.projectURL = nil
            self.roundTripState = .idle
            self.backStack = []
            self.forwardStack = []
            self.errorMessage = nil
            reanalyze()
            self.selectedAddress = image.defaultEntryPoints.first ?? image.baseAddress
            if image.kind == .adf && image.adfInfo?.filesystemKind == .ndos {
                self.activeCanvasTab = .entropy
            } else {
                self.activeCanvasTab = .disassembly
            }
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func openTrackSlice(startTrack: Int, count: Int, loadAddress: UInt32 = 0x0003_0000) {
        guard let target, target.kind == .adf else { return }
        do {
            let sliceImage = try ADFLoader.extractTrackSlice(
                adfData: target.rawBytes,
                startTrack: startTrack,
                trackCount: count,
                loadAddress: loadAddress
            )
            self.target = sliceImage
            self.project = DisDeluxeProject.makeDefault(for: sliceImage)
            self.projectURL = nil
            self.roundTripState = .idle
            self.activeCanvasTab = .disassembly
            reanalyze()
            self.selectedAddress = sliceImage.baseAddress
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func openProject(from url: URL) {
        do {
            let loaded = try DisDeluxeProject.load(from: url)
            self.project = loaded
            self.projectURL = url
            self.roundTripState = .idle
            if target != nil {
                reanalyze()
            }
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func saveProject(to url: URL? = nil) {
        guard let project else { return }
        let destination = url ?? projectURL
        guard let destination else { return }
        do {
            try project.save(to: destination)
            self.projectURL = destination
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func importIRAConfig(from url: URL) {
        guard var proj = project else { return }
        do {
            let text = try String(contentsOf: url, encoding: .utf8)
            IRAConfigCodec.parse(text, into: &proj)
            self.project = proj
            self.roundTripState = .idle
            reanalyze()
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func exportIRAConfig(to url: URL) {
        guard let project else { return }
        do {
            let text = IRAConfigCodec.emit(project)
            try text.write(to: url, atomically: true, encoding: .utf8)
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func exportAssembly(to url: URL) {
        guard let target, let project, let listing else { return }
        do {
            let emitted = AssemblyEmitter.emit(image: target, project: project, listing: listing)
            try emitted.source.write(to: url, atomically: true, encoding: .utf8)
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func reanalyze() {
        guard let target, let project else {
            listing = nil
            anchors = []
            hwScan = nil
            copperLists = []
            return
        }
        let analyzed = FlowAnalyzer.analyze(image: target, project: project)
        listing = analyzed
        anchors = SemanticAnchorScanner.scan(image: target, project: project, listing: analyzed)
        hwScan = HWScanAnalyzer.analyze(listing: analyzed, project: project)
        copperLists = CopperAnalyzer.analyzeAll(image: target, project: project, listing: analyzed)
    }

    func resolveIndirect(at callAddress: UInt32, targets: [UInt32]) {
        guard var proj = project, !targets.isEmpty else { return }
        proj.addIndirectTargets(targets, at: callAddress)
        self.project = proj
        self.roundTripState = .idle
        reanalyze()
    }

    func removeIndirectTarget(at callAddress: UInt32, target: UInt32) {
        guard var proj = project, var list = proj.indirectTargets[callAddress] else { return }
        list.removeAll { $0 == target }
        if list.isEmpty {
            proj.indirectTargets.removeValue(forKey: callAddress)
        } else {
            proj.indirectTargets[callAddress] = list
        }
        self.project = proj
        self.roundTripState = .idle
        reanalyze()
    }

    func inspectCopper(at address: UInt32, markRegion: Bool = false) {
        guard let target else { return }
        guard let report = CopperAnalyzer.analyze(at: address, in: target) else {
            errorMessage = "Cannot decode Copper list at \(BinaryRead.formatHex(address))."
            return
        }
        if markRegion, var proj = project {
            proj.reclassify(range: report.startAddress..<report.endAddress, to: .copperList)
            self.project = proj
            self.roundTripState = .idle
            reanalyze()
        } else if !copperLists.contains(where: { $0.startAddress == report.startAddress }) {
            copperLists.append(report)
            copperLists.sort { $0.startAddress < $1.startAddress }
        }
        selectedAddress = report.startAddress
        activeCanvasTab = .copper
    }

    func runRAMDiff(baseline: URL, compare: URL) {
        do {
            let bData = try RAMDiffEngine.loadRAMBytes(from: baseline)
            let cData = try RAMDiffEngine.loadRAMBytes(from: compare)
            ramDiffReport = RAMDiffEngine.diff(
                baseline: bData,
                compare: cData,
                baseAddress: target?.baseAddress ?? 0,
                baselineName: baseline.lastPathComponent,
                compareName: compare.lastPathComponent,
                project: project,
                listing: listing
            )
            activeCanvasTab = .ramDiff
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func connectVAmiga() {
        guard !vAmigaBusy else { return }
        vAmigaBusy = true
        let host = vAmigaHost
        let port = vAmigaPort
        Task.detached {
            let client = VAmigaRPCClient(host: host, port: port, timeoutSeconds: 2.5)
            let probeResult = VAmigaProbeRunner.run(commands: ["server", "r cpu"], client: client)
            await MainActor.run {
                self.vAmigaBusy = false
                self.vAmigaConnected = probeResult.connected
                if let cpu = probeResult.parsedCPU {
                    self.vAmigaCPU = cpu
                }
                self.vAmigaRecords.append(contentsOf: probeResult.commands)
                self.activeDrawerTab = .vamiga
                self.showBottomDrawer = true
            }
        }
    }

    /// Disconnect leaves vAmiga running (matches AmigaPlayground/DESIGN.md contract).
    func disconnectVAmiga() {
        if let patched = vAmigaPatchedConfig {
            try? VAmigaConfigPatcher().restore(config: patched)
            vAmigaPatchedConfig = nil
        }
        vAmigaConnected = false
    }

    func sendVAmigaCommand(_ command: String) {
        let trimmed = command.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !vAmigaBusy else { return }
        vAmigaBusy = true
        let host = vAmigaHost
        let port = vAmigaPort
        let cmdID = vAmigaNextID
        vAmigaNextID += 1
        Task.detached {
            let client = VAmigaRPCClient(host: host, port: port, timeoutSeconds: 3.0)
            let started = Date()
            let fmt = ISO8601DateFormatter()
            fmt.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            do {
                let resp = try client.send(command: trimmed, id: cmdID)
                let text = resp.result ?? ""
                let record = VAmigaCommandRecord(
                    id: cmdID,
                    command: trimmed,
                    response: text,
                    error: resp.errorMessage,
                    durationMs: Int(Date().timeIntervalSince(started) * 1000),
                    timestamp: fmt.string(from: started)
                )
                let parsedCPU = VAmigaOutputParser.parseCPURegisters(from: text)
                await MainActor.run {
                    self.vAmigaBusy = false
                    self.vAmigaConnected = true
                    self.vAmigaRecords.append(record)
                    if let parsedCPU { self.vAmigaCPU = parsedCPU }
                }
            } catch {
                let record = VAmigaCommandRecord(
                    id: cmdID,
                    command: trimmed,
                    response: "",
                    error: error.localizedDescription,
                    durationMs: Int(Date().timeIntervalSince(started) * 1000),
                    timestamp: fmt.string(from: started)
                )
                await MainActor.run {
                    self.vAmigaBusy = false
                    self.vAmigaRecords.append(record)
                }
            }
        }
    }

    func exportBPStateSnapshot(to url: URL) {
        guard let target else { return }
        let cpu = vAmigaCPU ?? VAmigaCPURegisters(
            pc: selectedAddress ?? target.defaultEntryPoints.first ?? target.baseAddress,
            sr: target.bpState?.sr ?? 0x2700,
            dataRegisters: target.bpState?.dataRegisters ?? Array(repeating: 0, count: 8),
            addressRegisters: target.bpState?.addressRegisters ?? Array(repeating: 0, count: 8),
            usp: target.bpState?.otherStackPointer
        )
        let customRegs = target.bpState?.customRegisters.isEmpty == false
            ? target.bpState!.customRegisters
            : Array(repeating: 0, count: 256)
        do {
            try BPStateWriter.write(chipRAM: target.rawBytes, customRegisters: customRegs, cpu: cpu, to: url)
            handoffStatusMessage = "Exported bpstate to \(url.lastPathComponent)"
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func handoffToAmigaPlayground(subroutineOnly: Bool) {
        guard let target, let project, let listing else { return }
        let subAddr: UInt32? = {
            guard subroutineOnly, let sel = selectedAddress else { return nil }
            return listing.subroutines.first { sel >= $0.address && sel < $0.endAddress }?.address
        }()
        let asm = SuiteHandoffExporter.exportForAmigaPlayground(
            image: target,
            project: project,
            listing: listing,
            subroutineAddress: subAddr
        )
        let name = subAddr.map { String(format: "sub_%06x", $0) } ?? (target.fileName as NSString).deletingPathExtension
        switch SuiteHandoffBridge.openInAmigaPlayground(assemblyText: asm, suggestedName: name) {
        case .success(let url):
            handoffStatusMessage = "Staged \(url.lastPathComponent) for AmigaPlayground"
        case .failure(let err):
            errorMessage = err.localizedDescription
        }
    }

    func handoffSelectionToRipDeluxe(length: Int = 4096) {
        guard let target else { return }
        let addr = selectedAddress ?? target.baseAddress
        let available = max(1, min(length, Int(target.endAddress &- addr)))
        let name = String(format: "%@_%06x", (target.fileName as NSString).deletingPathExtension, addr)
        switch SuiteHandoffBridge.openInRipDeluxe(
            image: target,
            address: addr,
            length: available,
            name: name,
            copperLists: copperLists
        ) {
        case .success(let res):
            handoffStatusMessage = "Staged \(res.manifest.sliceFileName) + manifest for RipDeluxe"
        case .failure(let err):
            errorMessage = err.localizedDescription
        }
    }

    func openSourceInADFinder() {
        guard let url = target?.sourceURL else { return }
        SuiteHandoffBridge.openInADFinder(url: url)
    }

    var filteredSubroutines: [HWScanEntry] {
        guard let hwScan else { return [] }
        return hwScan.entries.filter { entry in
            if selectedPureRAMOnly && !entry.isPureRAM { return false }
            if let tag = selectedHWTagFilter {
                if tag == .pureRAM { return entry.isPureRAM }
                return entry.transitiveTags.contains(tag)
            }
            return true
        }
    }

    func navigate(to address: UInt32, pushHistory: Bool = true) {
        if pushHistory, let current = selectedAddress, current != address {
            backStack.append(current)
            forwardStack.removeAll()
        }
        selectedAddress = address
    }

    func goBack() {
        guard let prev = backStack.popLast() else { return }
        if let current = selectedAddress { forwardStack.append(current) }
        selectedAddress = prev
    }

    func goForward() {
        guard let next = forwardStack.popLast() else { return }
        if let current = selectedAddress { backStack.append(current) }
        selectedAddress = next
    }

    func reclassifySelected(to kind: RegionKind) {
        guard let addr = selectedAddress, var proj = project else { return }
        let length: UInt32
        if let inst = listing?.instructions[addr] {
            length = UInt32(inst.length)
        } else if let ov = proj.regionOverride(at: addr) {
            proj.reclassify(range: ov.start..<ov.end, to: kind)
            self.project = proj
            self.roundTripState = .idle
            reanalyze()
            return
        } else {
            length = (kind == .dataLong || kind == .copperList) ? 4 : ((kind == .dataWord) ? 2 : 16)
        }
        let end = min(target?.endAddress ?? (addr &+ length), addr &+ length)
        if end > addr {
            proj.reclassify(range: addr..<end, to: kind)
            self.project = proj
            self.roundTripState = .idle
            reanalyze()
        }
    }

    func updateLabel(_ label: String, at address: UInt32) {
        guard var proj = project else { return }
        proj.setLabel(label, at: address)
        self.project = proj
        self.roundTripState = .idle
        reanalyze()
    }

    func updateComment(_ comment: String, at address: UInt32) {
        guard var proj = project else { return }
        proj.setComment(comment, at: address)
        self.project = proj
        self.roundTripState = .idle
        reanalyze()
    }

    func updateBanner(_ banner: String, at address: UInt32) {
        guard var proj = project else { return }
        proj.setBanner(banner, at: address)
        self.project = proj
        self.roundTripState = .idle
        reanalyze()
    }

    func verifyRoundTrip() {
        guard let target, let project, let listing else { return }
        let vasm = vasmPath
        roundTripState = .verifying
        Task.detached {
            let result = RoundTripVerifier.verify(
                image: target,
                project: project,
                listing: listing,
                vasmPath: vasm
            )
            await MainActor.run {
                if result.matched {
                    self.roundTripState = .matched(result)
                } else {
                    self.roundTripState = .failed(result)
                    self.activeDrawerTab = .roundTrip
                    self.showBottomDrawer = true
                }
            }
        }
    }
}
