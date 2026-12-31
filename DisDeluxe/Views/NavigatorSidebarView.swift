import DisDeluxeCore
import SwiftUI

struct NavigatorSidebarView: View {
    @Environment(WorkbenchStore.self) private var store

    var body: some View {
        List {
            if let target = store.target {
                Section("Target") {
                    LabeledContent("Kind", value: target.kind.displayName)
                    LabeledContent("Size", value: "\(target.rawBytes.count) B")
                    LabeledContent("Base", value: BinaryRead.formatHex(target.baseAddress))
                        .font(.system(.caption, design: .monospaced))
                    if let adf = target.adfInfo {
                        LabeledContent("Format", value: adf.filesystemKind.displayName)
                        LabeledContent("Bootblock", value: "\(adf.bootblock.magicString) \(adf.bootblock.isChecksumValid ? "✓" : "!")")
                        if let vol = adf.volumeName, !vol.isEmpty {
                            LabeledContent("Volume", value: vol)
                        }
                    }
                    if let bp = target.bpState {
                        Button("PC \(BinaryRead.formatHex(bp.pc))") {
                            store.navigate(to: bp.pc)
                        }
                        .buttonStyle(.plain)
                        .foregroundStyle(DisDeluxeTheme.accentCyan)
                    }
                }

                if !target.segments.isEmpty {
                    Section("Segments") {
                        ForEach(target.segments) { seg in
                            Button {
                                store.navigate(to: seg.baseAddress)
                            } label: {
                                HStack {
                                    Text(seg.name)
                                    Spacer()
                                    Text(BinaryRead.formatHex(seg.baseAddress))
                                        .font(.system(.caption2, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }

                if let adf = target.adfInfo, !adf.mirroredRuns.isEmpty {
                    Section("Mirrored Tracks") {
                        ForEach(adf.mirroredRuns) { run in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(run.description)
                                    .font(.caption)
                                HStack(spacing: 8) {
                                    Button("Load A") {
                                        store.openTrackSlice(startTrack: run.firstStartTrack, count: run.trackCount)
                                    }
                                    .font(.caption2)
                                    Button("Load B") {
                                        store.openTrackSlice(startTrack: run.secondStartTrack, count: run.trackCount)
                                    }
                                    .font(.caption2)
                                }
                            }
                        }
                    }
                }

                if !target.signatures.isEmpty {
                    Section("Signatures (\(target.signatures.count))") {
                        ForEach(target.signatures.prefix(40)) { sig in
                            Button {
                                if let addr = sig.address {
                                    store.navigate(to: addr)
                                }
                            } label: {
                                HStack {
                                    Text(sig.kind.displayName)
                                        .font(.caption)
                                    Spacer()
                                    if let addr = sig.address {
                                        Text(BinaryRead.formatHex(addr))
                                            .font(.system(.caption2, design: .monospaced))
                                            .foregroundStyle(DisDeluxeTheme.accentOrange)
                                    }
                                }
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }

            if let project = store.project, !project.regions.isEmpty {
                Section("Regions (\(project.regions.count))") {
                    ForEach(project.regions) { reg in
                        Button {
                            store.navigate(to: reg.start)
                        } label: {
                            HStack {
                                Text(reg.kind.displayName)
                                    .font(.caption)
                                Spacer()
                                Text(String(format: "$%x–$%x", reg.start, reg.end))
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .buttonStyle(.plain)
                    }
                }
            }

            if !store.anchors.isEmpty {
                Section("Semantic Anchors (\(store.anchors.count))") {
                    let grouped = Dictionary(grouping: store.anchors, by: \.category)
                    ForEach(AnchorCategory.allCases.filter { grouped[$0] != nil }, id: \.self) { category in
                        let items = grouped[category] ?? []
                        DisclosureGroup {
                            ForEach(items.prefix(30)) { anchor in
                                Button {
                                    store.navigate(to: anchor.address)
                                    store.activeCanvasTab = .disassembly
                                } label: {
                                    HStack(spacing: 6) {
                                        Text(BinaryRead.formatHex(anchor.address))
                                            .font(.system(.caption2, design: .monospaced))
                                            .foregroundStyle(DisDeluxeTheme.accentCyan)
                                        Text(anchor.registerName)
                                            .font(.system(.caption2, design: .monospaced).weight(.semibold))
                                        Spacer()
                                    }
                                }
                                .buttonStyle(.plain)
                                .help(anchor.instructionText)
                            }
                        } label: {
                            HStack {
                                Text(category.rawValue)
                                    .font(.caption.weight(.semibold))
                                Spacer()
                                Text("\(items.count)")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }

            if let hwScan = store.hwScan, !hwScan.entries.isEmpty {
                let subs = store.filteredSubroutines
                Section {
                    ForEach(subs) { sub in
                        Button {
                            store.navigate(to: sub.address)
                            store.focusedCallGraphAddress = sub.address
                        } label: {
                            HStack(spacing: 6) {
                                Circle()
                                    .fill(sub.isPureRAM ? DisDeluxeTheme.statusGreen : (sub.unresolvedIndirects.isEmpty ? DisDeluxeTheme.accentCyan : DisDeluxeTheme.accentOrange))
                                    .frame(width: 6, height: 6)
                                Text(sub.name)
                                    .font(.system(.caption, design: .monospaced))
                                    .lineLimit(1)
                                Spacer()
                                Text("\(sub.instructionCount)")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .buttonStyle(.plain)
                        .help(sub.isPureRAM ? "Pure RAM" : sub.transitiveTags.map(\.rawValue).joined(separator: ", "))
                    }
                } header: {
                    HStack {
                        Text("Subroutines (\(subs.count)/\(hwScan.entries.count))")
                        Spacer()
                        Menu {
                            Button("All") {
                                store.selectedHWTagFilter = nil
                                store.selectedPureRAMOnly = false
                            }
                            Button("Pure RAM (\(hwScan.pureRAMCount))") {
                                store.selectedHWTagFilter = .pureRAM
                                store.selectedPureRAMOnly = true
                            }
                            Divider()
                            ForEach(HardwareTag.allCases.filter { $0 != .pureRAM }, id: \.self) { tag in
                                Button("\(tag.rawValue) (\(hwScan.countsByTag[tag] ?? 0))") {
                                    store.selectedHWTagFilter = tag
                                    store.selectedPureRAMOnly = false
                                }
                            }
                        } label: {
                            Image(systemName: store.selectedHWTagFilter == nil ? "line.3.horizontal.decrease.circle" : "line.3.horizontal.decrease.circle.fill")
                                .font(.caption)
                                .foregroundStyle(store.selectedHWTagFilter == nil ? .secondary : DisDeluxeTheme.accentCyan)
                        }
                        .menuStyle(.borderlessButton)
                        .fixedSize()
                    }
                }
            }

            if let listing = store.listing, !listing.issues.isEmpty {
                Section("Issues (\(listing.issues.count))") {
                    ForEach(listing.issues.prefix(50)) { issue in
                        Button {
                            store.navigate(to: issue.address)
                            store.activeDrawerTab = .issues
                            store.showBottomDrawer = true
                        } label: {
                            HStack(spacing: 6) {
                                Circle()
                                    .fill(DisDeluxeTheme.accentOrange)
                                    .frame(width: 6, height: 6)
                                Text(BinaryRead.formatHex(issue.address))
                                    .font(.system(.caption2, design: .monospaced))
                                Text(issue.kind.displayName)
                                    .font(.caption)
                                    .lineLimit(1)
                            }
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
        .listStyle(.sidebar)
        .scrollContentBackground(.hidden)
    }
}
