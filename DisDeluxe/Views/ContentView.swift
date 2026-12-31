import AppKit
import DisDeluxeCore
import SwiftUI
import UniformTypeIdentifiers

struct ContentView: View {
    @Environment(WorkbenchStore.self) private var store

    var body: some View {
        @Bindable var store = store

        VStack(spacing: 0) {
            NavigationSplitView {
                NavigatorSidebarView()
                    .navigationSplitViewColumnWidth(min: 230, ideal: 265, max: 320)
            } content: {
                mainCanvas
                    .navigationSplitViewColumnWidth(min: 480, ideal: 760)
            } detail: {
                InspectorPanelView()
                    .navigationSplitViewColumnWidth(min: 260, ideal: 300, max: 360)
            }

            if store.showBottomDrawer {
                Divider()
                BottomDrawerView()
                    .frame(height: 190)
            }
        }
        .background(DisDeluxeBackground())
        .searchable(text: $store.searchText, prompt: "Filter address, label, opcode, register…")
        .toolbar {
            ToolbarItemGroup(placement: .navigation) {
                Button {
                    openPanel()
                } label: {
                    Label("Open", systemImage: "folder")
                }

                Button {
                    store.goBack()
                } label: {
                    Label("Back", systemImage: "chevron.left")
                }
                .disabled(!store.canGoBack)

                Button {
                    store.goForward()
                } label: {
                    Label("Forward", systemImage: "chevron.right")
                }
                .disabled(!store.canGoForward)
            }

            ToolbarItem(placement: .principal) {
                if let target = store.target {
                    HStack(spacing: 10) {
                        Text("\(target.fileName) @ \(BinaryRead.formatHex(target.baseAddress))")
                            .font(.system(.subheadline, design: .monospaced).weight(.semibold))
                        RoundTripBadge(state: store.roundTripState)
                    }
                } else {
                    Text("DisDeluxe")
                        .font(.headline)
                }
            }

            ToolbarItemGroup(placement: .primaryAction) {
                Menu {
                    Button("Send Subroutine to AmigaPlayground") {
                        store.handoffToAmigaPlayground(subroutineOnly: true)
                    }
                    .disabled(store.listing == nil)
                    Button("Send Full Assembly to AmigaPlayground") {
                        store.handoffToAmigaPlayground(subroutineOnly: false)
                    }
                    .disabled(store.listing == nil)
                    Divider()
                    Button("Send 4 KB Slice to RipDeluxe") {
                        store.handoffSelectionToRipDeluxe(length: 4096)
                    }
                    .disabled(store.target == nil)
                    Button("Open Source in ADFinder") {
                        store.openSourceInADFinder()
                    }
                    .disabled(store.target?.sourceURL == nil)
                    Divider()
                    Button("Export bpstate Snapshot…") {
                        exportBPStatePanel()
                    }
                    .disabled(store.target == nil)
                } label: {
                    Label("Handoff", systemImage: "square.and.arrow.up")
                }

                Button {
                    store.verifyRoundTrip()
                } label: {
                    Label("Verify", systemImage: "checkmark.seal")
                }
                .disabled(store.listing == nil)

                Button {
                    store.showBottomDrawer.toggle()
                } label: {
                    Label("Drawer", systemImage: "rectangle.bottomthird.inset.filled")
                }
            }
        }
        .onDrop(of: [.fileURL], isTargeted: nil) { providers in
            handleDrop(providers: providers)
        }
    }

    @ViewBuilder
    private var mainCanvas: some View {
        @Bindable var store = store

        if store.target == nil {
            emptyState
        } else {
            VStack(spacing: 0) {
                HStack {
                    Picker("View", selection: $store.activeCanvasTab) {
                        ForEach(CanvasTab.allCases) { tab in
                            Text(tab.rawValue).tag(tab)
                        }
                    }
                    .pickerStyle(.segmented)
                    .frame(maxWidth: 500)

                    Spacer()

                    if let listing = store.listing {
                        Text("\(listing.instructions.count) instructions · \(listing.subroutines.count) subs")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(DisDeluxeTheme.cardFill)

                Divider()

                switch store.activeCanvasTab {
                case .disassembly:
                    DisassemblyCanvasView()
                case .hex:
                    HexView()
                case .copper:
                    CopperListView()
                case .callGraph:
                    CallGraphView()
                case .ramDiff:
                    RAMDiffView()
                case .entropy:
                    EntropyMapView()
                }
            }
        }
    }

    private var emptyState: some View {
        VStack(spacing: 16) {
            Image(systemName: "cpu")
                .font(.system(size: 44))
                .foregroundStyle(DisDeluxeTheme.accentCyan)
            Text("Drop an Amiga target to begin")
                .font(.title3.weight(.semibold))
            Text("ADF disk image, HUNK executable, raw binary, or AREK snapshot folder")
                .font(.callout)
                .foregroundStyle(.secondary)
            Button("Open Target…") { openPanel() }
                .buttonStyle(.borderedProminent)
                .tint(DisDeluxeTheme.accentCyan)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func openPanel() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url {
            store.handleOpenURL(url)
        }
    }

    private func handleDrop(providers: [NSItemProvider]) -> Bool {
        guard let provider = providers.first(where: { $0.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) }) else {
            return false
        }
        provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
            let url: URL?
            if let data = item as? Data {
                url = URL(dataRepresentation: data, relativeTo: nil)
            } else {
                url = item as? URL
            }
            if let url {
                Task { @MainActor in
                    store.handleOpenURL(url)
                }
            }
        }
        return true
    }

    private func exportBPStatePanel() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "bpstate"
        if panel.runModal() == .OK, let url = panel.url {
            store.exportBPStateSnapshot(to: url)
        }
    }
}
