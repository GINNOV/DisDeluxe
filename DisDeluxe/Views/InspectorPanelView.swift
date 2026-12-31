import DisDeluxeCore
import SwiftUI

struct InspectorPanelView: View {
    @Environment(WorkbenchStore.self) private var store
    @State private var labelDraft: String = ""
    @State private var commentDraft: String = ""
    @State private var bannerDraft: String = ""
    @State private var indirectDraft: String = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                if let addr = store.selectedAddress, let target = store.target {
                    GroupBox("Selection") {
                        VStack(alignment: .leading, spacing: 6) {
                            LabeledContent("Address", value: BinaryRead.formatHex(addr))
                                .font(.system(.caption, design: .monospaced))
                            if let off = target.fileOffset(forAddress: addr) {
                                LabeledContent("File offset", value: String(format: "0x%X (%d)", off, off))
                                    .font(.system(.caption, design: .monospaced))
                            }
                            if let hwName = HardwareSymbols.name(forAddress: addr) {
                                LabeledContent("Register", value: hwName)
                                    .font(.system(.caption, design: .monospaced))
                                if let desc = HardwareSymbols.description(forAddress: addr) {
                                    Text(desc)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            if let inst = store.listing?.instructions[addr] {
                                let hwAddrs = store.listing?.allHardwareAddresses(at: addr) ?? []
                                ForEach(hwAddrs, id: \.self) { hw in
                                    if let name = HardwareSymbols.name(forAddress: hw) {
                                        VStack(alignment: .leading, spacing: 1) {
                                            Text("\(name) (\(BinaryRead.formatHex(hw)))")
                                                .font(.system(.caption2, design: .monospaced).weight(.semibold))
                                                .foregroundStyle(DisDeluxeTheme.accentCyan)
                                            if let desc = HardwareSymbols.description(forAddress: hw) {
                                                Text(desc)
                                                    .font(.caption2)
                                                    .foregroundStyle(.secondary)
                                            }
                                        }
                                    }
                                }
                                if let lvo = inst.lvoOffset {
                                    let lvoName = HardwareSymbols.lvoName(forOffset: lvo) ?? "LVO(\(lvo))"
                                    Text("\(lvoName) (\(lvo))")
                                        .font(.system(.caption2, design: .monospaced).weight(.semibold))
                                        .foregroundStyle(DisDeluxeTheme.accentCyan)
                                    if let hint = HardwareSymbols.lvoContextHint(forOffset: lvo) ?? HardwareSymbols.lvoDescription(forOffset: lvo) {
                                        Text(hint)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                            if let ov = store.project?.regionOverride(at: addr) {
                                LabeledContent("Region", value: ov.kind.displayName)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    GroupBox("Reclassify") {
                        LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 6) {
                            Button("Code (C)") { store.reclassifySelected(to: .code) }
                            Button("Data (D)") { store.reclassifySelected(to: .dataByte) }
                            Button("Word") { store.reclassifySelected(to: .dataWord) }
                            Button("Long") { store.reclassifySelected(to: .dataLong) }
                            Button("Text (T)") { store.reclassifySelected(to: .text) }
                            Button("Copper (P)") { store.reclassifySelected(to: .copperList) }
                            Button("Jump Table (J)") { store.reclassifySelected(to: .jumpTable) }
                            Button("Struct") { store.reclassifySelected(to: .structRegion) }
                        }
                        .controlSize(.small)
                    }

                    GroupBox("Annotations") {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Label")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            HStack {
                                TextField("sub_30040", text: $labelDraft)
                                    .textFieldStyle(.roundedBorder)
                                    .font(.system(.caption, design: .monospaced))
                                    .onSubmit { store.updateLabel(labelDraft, at: addr) }
                                Button("Set") { store.updateLabel(labelDraft, at: addr) }
                                    .controlSize(.small)
                            }

                            Text("Comment")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            HStack {
                                TextField("Note", text: $commentDraft)
                                    .textFieldStyle(.roundedBorder)
                                    .font(.system(.caption, design: .monospaced))
                                    .onSubmit { store.updateComment(commentDraft, at: addr) }
                                Button("Set") { store.updateComment(commentDraft, at: addr) }
                                    .controlSize(.small)
                            }

                            Text("Banner")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            HStack {
                                TextField("Section header", text: $bannerDraft)
                                    .textFieldStyle(.roundedBorder)
                                    .font(.system(.caption, design: .monospaced))
                                    .onSubmit { store.updateBanner(bannerDraft, at: addr) }
                                Button("Set") { store.updateBanner(bannerDraft, at: addr) }
                                    .controlSize(.small)
                            }
                        }
                    }

                    if let inst = store.listing?.instructions[addr],
                       inst.flow == .indirectCall || inst.flow == .indirectBranch {
                        GroupBox("Indirect Targets") {
                            VStack(alignment: .leading, spacing: 8) {
                                let resolved = store.project?.indirectTargets[addr] ?? []
                                if !resolved.isEmpty {
                                    ForEach(resolved, id: \.self) { targetAddr in
                                        HStack {
                                            Button(BinaryRead.formatHex(targetAddr)) {
                                                store.navigate(to: targetAddr)
                                            }
                                            .font(.system(.caption, design: .monospaced))
                                            .foregroundStyle(DisDeluxeTheme.accentCyan)
                                            .buttonStyle(.plain)
                                            Spacer()
                                            Button {
                                                store.removeIndirectTarget(at: addr, target: targetAddr)
                                            } label: {
                                                Image(systemName: "xmark.circle")
                                                    .foregroundStyle(.secondary)
                                            }
                                            .buttonStyle(.plain)
                                        }
                                    }
                                }
                                HStack {
                                    TextField("$30dca, $316e6", text: $indirectDraft)
                                        .textFieldStyle(.roundedBorder)
                                        .font(.system(.caption, design: .monospaced))
                                        .onSubmit { applyIndirect(at: addr) }
                                    Button("Resolve") { applyIndirect(at: addr) }
                                        .controlSize(.small)
                                }
                            }
                        }
                    }

                    if let listing = store.listing {
                        let incoming = listing.xrefsTo[addr] ?? []
                        let outgoing = listing.xrefsFrom[addr] ?? []

                        if !incoming.isEmpty {
                            GroupBox("References In (\(incoming.count))") {
                                VStack(alignment: .leading, spacing: 4) {
                                    ForEach(incoming.prefix(20)) { xr in
                                        Button {
                                            store.navigate(to: xr.from)
                                        } label: {
                                            HStack {
                                                Text(BinaryRead.formatHex(xr.from))
                                                    .font(.system(.caption, design: .monospaced))
                                                    .foregroundStyle(DisDeluxeTheme.accentCyan)
                                                Spacer()
                                                Text(xr.kind.rawValue)
                                                    .font(.caption2)
                                                    .foregroundStyle(.secondary)
                                            }
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                            }
                        }

                        if !outgoing.isEmpty {
                            GroupBox("References Out (\(outgoing.count))") {
                                VStack(alignment: .leading, spacing: 4) {
                                    ForEach(outgoing.prefix(20)) { xr in
                                        Button {
                                            store.navigate(to: xr.to)
                                        } label: {
                                            HStack {
                                                Text(BinaryRead.formatHex(xr.to))
                                                    .font(.system(.caption, design: .monospaced))
                                                    .foregroundStyle(DisDeluxeTheme.accentCyan)
                                                Spacer()
                                                Text(xr.kind.rawValue)
                                                    .font(.caption2)
                                                    .foregroundStyle(.secondary)
                                            }
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                            }
                        }
                    }
                } else {
                    Text("Select an address to inspect")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(12)
        }
        .onChange(of: store.selectedAddress) { _, newAddr in
            syncDrafts(for: newAddr)
        }
        .onAppear {
            syncDrafts(for: store.selectedAddress)
        }
    }

    private func syncDrafts(for address: UInt32?) {
        guard let address, let project = store.project else {
            labelDraft = ""
            commentDraft = ""
            bannerDraft = ""
            return
        }
        labelDraft = project.labels[address] ?? ""
        commentDraft = project.comments[address] ?? ""
        bannerDraft = project.banners[address] ?? ""
        indirectDraft = ""
    }

    private func applyIndirect(at address: UInt32) {
        let parsed = indirectDraft
            .replacingOccurrences(of: ",", with: " ")
            .split(whereSeparator: \.isWhitespace)
            .compactMap { BinaryRead.parseHexOrDecimal(String($0)) }
        guard !parsed.isEmpty else { return }
        store.resolveIndirect(at: address, targets: parsed)
        indirectDraft = ""
    }
}
