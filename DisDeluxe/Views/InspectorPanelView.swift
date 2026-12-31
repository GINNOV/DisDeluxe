import DisDeluxeCore
import SwiftUI

struct InspectorPanelView: View {
    @Environment(WorkbenchStore.self) private var store
    @State private var labelDraft: String = ""
    @State private var commentDraft: String = ""
    @State private var bannerDraft: String = ""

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
    }
}
