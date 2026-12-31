import AppKit
import DisDeluxeCore
import SwiftUI
import UniformTypeIdentifiers

@main
enum DisDeluxeMain {
    static func main() {
        if CommandLine.arguments.contains("--mcp-server") {
            DisDeluxeMCPServer.runStdio()
        }
        DisDeluxeApp.main()
    }
}

struct DisDeluxeApp: App {
    @State private var store = WorkbenchStore()
    @StateObject private var updaterController = UpdaterController()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environment(store)
                .preferredColorScheme(.dark)
                .sheet(isPresented: $store.showSettingsSheet) {
                    SettingsView()
                        .environment(store)
                        .preferredColorScheme(.dark)
                }
                .sheet(item: Binding(
                    get: { store.pendingRawURL.map(PendingFile.init(url:)) },
                    set: { store.pendingRawURL = $0?.url }
                )) { item in
                    OpenRawSheet(url: item.url) { base, entry in
                        store.pendingRawURL = nil
                        store.loadTarget(url: item.url, baseAddress: base, entryPoints: entry.map { [$0] })
                    } onCancel: {
                        store.pendingRawURL = nil
                    }
                    .preferredColorScheme(.dark)
                }
                .alert("Error", isPresented: Binding(
                    get: { store.errorMessage != nil },
                    set: { if !$0 { store.errorMessage = nil } }
                )) {
                    Button("OK", role: .cancel) { store.errorMessage = nil }
                } message: {
                    Text(store.errorMessage ?? "")
                }
        }
        .defaultSize(width: 1360, height: 860)
        .commands {
            UpdaterCommands(updaterController: updaterController)

            CommandGroup(replacing: .newItem) {
                Button("Open Target…") { openTargetPanel() }
                    .keyboardShortcut("o", modifiers: .command)
                Button("Open Project…") { openProjectPanel() }
                Button("Save Project") { saveProjectAction(forcePanel: false) }
                    .keyboardShortcut("s", modifiers: .command)
                    .disabled(store.project == nil)
                Button("Save Project As…") { saveProjectAction(forcePanel: true) }
                    .keyboardShortcut("s", modifiers: [.command, .shift])
                    .disabled(store.project == nil)

                Divider()

                Button("Import IRA Config…") { importCNFPanel() }
                    .disabled(store.project == nil)
                Button("Export IRA Config…") { exportCNFPanel() }
                    .disabled(store.project == nil)
                Button("Export Assembly…") { exportAsmPanel() }
                    .disabled(store.listing == nil)
            }

            CommandGroup(after: .toolbar) {
                Button("Verify Round-Trip") { store.verifyRoundTrip() }
                    .keyboardShortcut("b", modifiers: .command)
                    .disabled(store.listing == nil)

                Button("Toggle Bottom Drawer") { store.showBottomDrawer.toggle() }
                    .keyboardShortcut("j", modifiers: .command)
            }

            CommandGroup(replacing: .appSettings) {
                Button("Settings…") { store.showSettingsSheet = true }
                    .keyboardShortcut(",", modifiers: .command)
            }
        }
    }

    private func openTargetPanel() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url {
            store.handleOpenURL(url)
        }
    }

    private func openProjectPanel() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url {
            store.openProject(from: url)
        }
    }

    private func saveProjectAction(forcePanel: Bool) {
        if !forcePanel, let existing = store.projectURL {
            store.saveProject(to: existing)
            return
        }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = (store.target?.fileName ?? "project") + ".disdeluxe"
        panel.allowedContentTypes = [.folder]
        if panel.runModal() == .OK, let url = panel.url {
            store.saveProject(to: url)
        }
    }

    private func importCNFPanel() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.allowedContentTypes = [UTType(filenameExtension: "cnf") ?? .plainText]
        if panel.runModal() == .OK, let url = panel.url {
            store.importIRAConfig(from: url)
        }
    }

    private func exportCNFPanel() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = (store.target?.fileName ?? "disasm") + ".cnf"
        if panel.runModal() == .OK, let url = panel.url {
            store.exportIRAConfig(to: url)
        }
    }

    private func exportAsmPanel() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = (store.target?.fileName ?? "disasm") + ".asm"
        if panel.runModal() == .OK, let url = panel.url {
            store.exportAssembly(to: url)
        }
    }
}

private struct PendingFile: Identifiable {
    let url: URL
    var id: URL { url }
}
