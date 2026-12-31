import DisDeluxeCore
import SwiftUI

struct CallGraphView: View {
    @Environment(WorkbenchStore.self) private var store

    private var activeEntry: HWScanEntry? {
        guard let report = store.hwScan else { return nil }
        if let focused = store.focusedCallGraphAddress,
           let match = report.entries.first(where: { $0.address == focused }) {
            return match
        }
        if let selected = store.selectedAddress,
           let match = report.entries.first(where: { selected >= $0.address && selected < $0.endAddress }) {
            return match
        }
        return report.entries.first
    }

    var body: some View {
        if let report = store.hwScan {
            VStack(spacing: 0) {
                summaryStrip(report)
                Divider()

                if let entry = activeEntry {
                    neighborhoodPane(entry, report: report)
                        .frame(maxHeight: 240)
                    Divider()
                }

                subroutineTable(store.filteredSubroutines)
            }
            .background(DisDeluxeTheme.wellBackground)
        } else {
            Text("Load a target to analyze hardware boundaries and call graph.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(DisDeluxeTheme.wellBackground)
        }
    }

    private func summaryStrip(_ report: HWScanReport) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                filterButton("All (\(report.entries.count))", active: store.selectedHWTagFilter == nil) {
                    store.selectedHWTagFilter = nil
                    store.selectedPureRAMOnly = false
                }
                filterButton("Pure RAM (\(report.pureRAMCount))", active: store.selectedHWTagFilter == .pureRAM, tint: DisDeluxeTheme.statusGreen) {
                    store.selectedHWTagFilter = .pureRAM
                    store.selectedPureRAMOnly = true
                }
                ForEach(HardwareTag.allCases.filter { $0 != .pureRAM && (report.countsByTag[$0] ?? 0) > 0 }, id: \.self) { tag in
                    filterButton("\(tag.rawValue) (\(report.countsByTag[tag] ?? 0))", active: store.selectedHWTagFilter == tag, tint: DisDeluxeTheme.accentCyan) {
                        store.selectedHWTagFilter = tag
                        store.selectedPureRAMOnly = false
                    }
                }
                if report.unresolvedIndirectCount > 0 {
                    Text("\(report.unresolvedIndirectCount) unresolved indirect")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(DisDeluxeTheme.accentOrange)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(DisDeluxeTheme.accentOrange.opacity(0.16), in: Capsule())
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
        }
        .background(DisDeluxeTheme.cardFill)
    }

    private func filterButton(_ title: String, active: Bool, tint: Color = DisDeluxeTheme.accentCyan, action: @escaping () -> Void) -> some View {
        Button(title, action: action)
            .font(.caption.weight(.semibold))
            .padding(.horizontal, 10)
            .padding(.vertical, 4)
            .background(active ? tint.opacity(0.24) : DisDeluxeTheme.cardFill, in: Capsule())
            .overlay(Capsule().stroke(active ? tint : DisDeluxeTheme.cardStroke, lineWidth: 1))
            .buttonStyle(.plain)
    }

    private func neighborhoodPane(_ entry: HWScanEntry, report: HWScanReport) -> some View {
        let byAddr = Dictionary(uniqueKeysWithValues: report.entries.map { ($0.address, $0) })
        return HStack(alignment: .top, spacing: 14) {
            VStack(alignment: .leading, spacing: 6) {
                Text("Callers (\(entry.callers.count))")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                ScrollView {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(entry.callers, id: \.self) { addr in
                            Button {
                                store.navigate(to: addr)
                                store.activeCanvasTab = .disassembly
                            } label: {
                                Text(BinaryRead.formatHex(addr))
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(DisDeluxeTheme.accentCyan)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(10)
            .background(DisDeluxeTheme.cardFill, in: RoundedRectangle(cornerRadius: 8))

            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text(entry.name)
                        .font(.system(.headline, design: .monospaced))
                        .foregroundStyle(DisDeluxeTheme.accentCyan)
                    Spacer()
                    Button("Open Disasm") {
                        store.navigate(to: entry.address)
                        store.activeCanvasTab = .disassembly
                    }
                    .controlSize(.small)
                }
                Text("\(BinaryRead.formatHex(entry.address)) – \(BinaryRead.formatHex(entry.endAddress)) · \(entry.instructionCount) instructions")
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)

                tagRow("Direct", entry.directTags.isEmpty ? [.pureRAM] : entry.directTags, color: entry.directTags.isEmpty ? DisDeluxeTheme.statusGreen : DisDeluxeTheme.accentCyan)
                tagRow("Transitive", entry.isPureRAM ? [.pureRAM] : entry.transitiveTags, color: entry.isPureRAM ? DisDeluxeTheme.statusGreen : DisDeluxeTheme.accentOrange)

                if !entry.unresolvedIndirects.isEmpty {
                    HStack(spacing: 6) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(DisDeluxeTheme.accentOrange)
                        ForEach(entry.unresolvedIndirects, id: \.self) { u in
                            Button(BinaryRead.formatHex(u)) {
                                store.navigate(to: u)
                                store.activeCanvasTab = .disassembly
                            }
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(DisDeluxeTheme.accentOrange)
                            .buttonStyle(.plain)
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(12)
            .background(DisDeluxeTheme.cardFill, in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).stroke(DisDeluxeTheme.accentCyan.opacity(0.45), lineWidth: 1))

            VStack(alignment: .leading, spacing: 6) {
                Text("Callees (\(entry.callees.count))")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                ScrollView {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(entry.callees, id: \.self) { addr in
                            Button {
                                store.focusedCallGraphAddress = addr
                                store.navigate(to: addr)
                            } label: {
                                HStack {
                                    Text(byAddr[addr]?.name ?? BinaryRead.formatHex(addr))
                                        .font(.system(.caption, design: .monospaced))
                                        .foregroundStyle(DisDeluxeTheme.accentCyan)
                                    Spacer()
                                    if let c = byAddr[addr], c.isPureRAM {
                                        Text("RAM")
                                            .font(.system(size: 9, weight: .semibold))
                                            .foregroundStyle(DisDeluxeTheme.statusGreen)
                                    }
                                }
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(10)
            .background(DisDeluxeTheme.cardFill, in: RoundedRectangle(cornerRadius: 8))
        }
        .padding(12)
    }

    private func tagRow(_ label: String, _ tags: [HardwareTag], color: Color) -> some View {
        HStack(spacing: 6) {
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .frame(width: 64, alignment: .leading)
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 4) {
                    ForEach(tags, id: \.self) { tag in
                        Text(tag.rawValue)
                            .font(.system(size: 10, weight: .semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(color.opacity(0.18), in: Capsule())
                            .foregroundStyle(color)
                    }
                }
            }
        }
    }

    private func subroutineTable(_ entries: [HWScanEntry]) -> some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 0) {
                ForEach(entries) { entry in
                    let isSelected = activeEntry?.address == entry.address
                    Button {
                        store.focusedCallGraphAddress = entry.address
                    } label: {
                        HStack(spacing: 12) {
                            Text(BinaryRead.formatHex(entry.address))
                                .foregroundStyle(.secondary)
                                .frame(width: 72, alignment: .leading)
                            Text(entry.name)
                                .foregroundStyle(DisDeluxeTheme.accentCyan)
                                .frame(width: 140, alignment: .leading)
                                .lineLimit(1)
                            Text("\(entry.instructionCount)")
                                .foregroundStyle(.secondary)
                                .frame(width: 44, alignment: .trailing)
                            Text("\(entry.callers.count) in / \(entry.callees.count) out")
                                .foregroundStyle(.secondary)
                                .frame(width: 96, alignment: .leading)
                            Text(entry.isPureRAM ? "Pure RAM" : entry.transitiveTags.map(\.rawValue).joined(separator: ", "))
                                .foregroundStyle(entry.isPureRAM ? DisDeluxeTheme.statusGreen : .primary)
                                .lineLimit(1)
                            Spacer()
                            if !entry.unresolvedIndirects.isEmpty {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .foregroundStyle(DisDeluxeTheme.accentOrange)
                            }
                        }
                        .font(.system(.caption, design: .monospaced))
                        .padding(.horizontal, 12)
                        .padding(.vertical, 4)
                        .background(isSelected ? DisDeluxeTheme.selectionFill : .clear)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.vertical, 4)
        }
    }
}
