import DisDeluxeCore
import SwiftUI

struct CopperListView: View {
    @Environment(WorkbenchStore.self) private var store
    @State private var selectedStart: UInt32?
    @State private var addressInput: String = ""

    private var activeReport: CopperListReport? {
        if let selectedStart, let match = store.copperLists.first(where: { $0.startAddress == selectedStart }) {
            return match
        }
        return store.copperLists.first
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                if !store.copperLists.isEmpty {
                    Picker("List", selection: Binding(
                        get: { activeReport?.startAddress ?? 0 },
                        set: { selectedStart = $0 }
                    )) {
                        ForEach(store.copperLists) { rep in
                            Text(rep.sourceLabel).tag(rep.startAddress)
                        }
                    }
                    .frame(maxWidth: 260)
                }

                Spacer()

                TextField("$3013a", text: $addressInput)
                    .font(.system(.caption, design: .monospaced))
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 110)
                    .onSubmit { inspectInput(mark: false) }

                Button("Inspect") { inspectInput(mark: false) }
                    .controlSize(.small)

                Button("Mark Region") { inspectInput(mark: true) }
                    .controlSize(.small)
                    .tint(DisDeluxeTheme.accentCyan)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(DisDeluxeTheme.cardFill)

            Divider()

            if let report = activeReport {
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        summaryBar(report)

                        if !report.palette.isEmpty {
                            paletteGrid(report.palette)
                        }

                        if !report.bitplanes.isEmpty {
                            bitplaneStrip(report.bitplanes)
                        }

                        instructionTable(report)
                    }
                    .padding(14)
                }
                .background(DisDeluxeTheme.wellBackground)
            } else {
                VStack(spacing: 10) {
                    Image(systemName: "list.bullet.rectangle")
                        .font(.system(size: 32))
                        .foregroundStyle(DisDeluxeTheme.accentOrange)
                    Text("No Copper lists detected yet")
                        .font(.callout.weight(.semibold))
                    Text("Enter a start address above or reclassify a range with P.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(DisDeluxeTheme.wellBackground)
            }
        }
        .onAppear {
            if let addr = store.selectedAddress, addressInput.isEmpty {
                addressInput = BinaryRead.formatHex(addr)
            }
            if selectedStart == nil {
                selectedStart = store.copperLists.first?.startAddress
            }
        }
    }

    private func inspectInput(mark: Bool) {
        guard let addr = BinaryRead.parseHexOrDecimal(addressInput) else { return }
        store.inspectCopper(at: addr, markRegion: mark)
        selectedStart = addr
    }

    private func summaryBar(_ report: CopperListReport) -> some View {
        HStack(spacing: 10) {
            pill("Moves", "\(report.moveCount)", DisDeluxeTheme.accentCyan)
            pill("Waits", "\(report.waitCount)", DisDeluxeTheme.accentOrange)
            if let depth = report.bitplaneDepth {
                let flags = [report.isHires ? "Hires" : nil, report.isInterlaced ? "Lace" : nil, report.isHAM ? "HAM" : nil]
                    .compactMap { $0 }
                    .joined(separator: " ")
                pill("Bitplanes", flags.isEmpty ? "\(depth)" : "\(depth) (\(flags))", DisDeluxeTheme.accentCyan)
            }
            if let s = report.diwstrt, let e = report.diwstop {
                pill("DIW", String(format: "$%04X–$%04X", s, e), .secondary)
            }
            if let s = report.ddfstrt, let e = report.ddfstop {
                pill("DDF", String(format: "$%04X–$%04X", s, e), .secondary)
            }
            pill("END", report.terminatedByEnd ? "Terminated" : "Truncated", report.terminatedByEnd ? DisDeluxeTheme.statusGreen : DisDeluxeTheme.accentOrange)
        }
    }

    private func pill(_ title: String, _ value: String, _ color: Color) -> some View {
        HStack(spacing: 5) {
            Text(title)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.system(.caption2, design: .monospaced).weight(.semibold))
                .foregroundStyle(color)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .background(DisDeluxeTheme.cardFill, in: Capsule())
        .overlay(Capsule().stroke(DisDeluxeTheme.cardStroke, lineWidth: 1))
    }

    private func paletteGrid(_ entries: [CopperPaletteEntry]) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Palette (\(entries.count) colors)")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            LazyVGrid(columns: Array(repeating: GridItem(.adaptive(minimum: 52), spacing: 6), count: 8), spacing: 6) {
                ForEach(entries) { entry in
                    VStack(spacing: 3) {
                        RoundedRectangle(cornerRadius: 4)
                            .fill(DisDeluxeTheme.color(fromRGB12: entry.rgb12))
                            .frame(height: 24)
                            .overlay(RoundedRectangle(cornerRadius: 4).stroke(.white.opacity(0.25), lineWidth: 0.5))
                        Text(String(format: "C%02d $%03X", entry.index, entry.rgb12))
                            .font(.system(size: 9, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                    .help(String(format: "COLOR%02d = $%03X @ %@", entry.index, entry.rgb12, BinaryRead.formatHex(entry.address)))
                }
            }
        }
    }

    private func bitplaneStrip(_ planes: [CopperBitplanePointer]) -> some View {
        HStack(spacing: 8) {
            ForEach(planes) { bp in
                Button {
                    if let addr = bp.combinedAddress, store.target?.containsAddress(addr) == true {
                        store.navigate(to: addr)
                        store.activeCanvasTab = .hex
                    }
                } label: {
                    Text("BPL\(bp.plane): \(bp.combinedAddress.map { BinaryRead.formatHex($0) } ?? "—")")
                        .font(.system(.caption2, design: .monospaced))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(DisDeluxeTheme.cardFill, in: RoundedRectangle(cornerRadius: 6))
                }
                .buttonStyle(.plain)
            }
        }
    }

    private func instructionTable(_ report: CopperListReport) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            ForEach(report.instructions) { row in
                Button {
                    store.navigate(to: row.address)
                    store.activeCanvasTab = .disassembly
                } label: {
                    HStack(spacing: 12) {
                        Text(BinaryRead.formatHex(row.address))
                            .foregroundStyle(.secondary)
                            .frame(width: 72, alignment: .leading)
                        Text(String(format: "%04x %04x", row.word1, row.word2))
                            .foregroundStyle(.secondary.opacity(0.75))
                            .frame(width: 88, alignment: .leading)
                        Text(row.mnemonic)
                            .fontWeight(.semibold)
                            .foregroundStyle(DisDeluxeTheme.accentOrange)
                            .frame(width: 48, alignment: .leading)
                        Text(row.detail)
                            .foregroundStyle(.primary)
                        if let rgb = row.colorRGB12 {
                            RoundedRectangle(cornerRadius: 3)
                                .fill(DisDeluxeTheme.color(fromRGB12: rgb))
                                .frame(width: 14, height: 14)
                                .overlay(RoundedRectangle(cornerRadius: 3).stroke(.white.opacity(0.3), lineWidth: 0.5))
                        }
                        Spacer()
                    }
                    .font(.system(.caption, design: .monospaced))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2)
                }
                .buttonStyle(.plain)
            }
        }
    }
}
