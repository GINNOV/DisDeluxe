import AppKit
import DisDeluxeCore
import SwiftUI

struct SettingsView: View {
    @Environment(WorkbenchStore.self) private var store
    @Environment(\.dismiss) private var dismiss
    @State private var copiedLabel: String?

    var body: some View {
        @Bindable var store = store

        VStack(alignment: .leading, spacing: 16) {
            Text("Settings")
                .font(.title3.weight(.semibold))

            GroupBox("Toolchain") {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        TextField("vasmm68k_mot path", text: $store.vasmPath)
                            .font(.system(.caption, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                        Button("Check") {
                            store.refreshVasmVersion()
                        }
                    }
                    Text(store.vasmVersionText)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            GroupBox("Headless MCP Server") {
                VStack(alignment: .leading, spacing: 10) {
                    Text(DisDeluxeMCPServer.codexCLICommand())
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(DisDeluxeTheme.wellBackground, in: RoundedRectangle(cornerRadius: 6))

                    HStack {
                        Button("Copy Codex Command") {
                            copy(DisDeluxeMCPServer.codexCLICommand(), tag: "codex")
                        }
                        Button("Copy JSON Config") {
                            copy(DisDeluxeMCPServer.standardMCPConfigJSON(), tag: "json")
                        }
                        if let copiedLabel {
                            Text("Copied \(copiedLabel)")
                                .font(.caption)
                                .foregroundStyle(DisDeluxeTheme.statusGreen)
                        }
                    }

                    Divider()

                    ForEach(DisDeluxeMCPServer.toolSummaries, id: \.name) { item in
                        HStack(alignment: .top, spacing: 8) {
                            Text(item.name)
                                .font(.system(.caption, design: .monospaced).weight(.semibold))
                                .foregroundStyle(DisDeluxeTheme.accentCyan)
                                .frame(width: 145, alignment: .leading)
                            Text(item.summary)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }

            HStack {
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 580)
    }

    private func copy(_ text: String, tag: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        copiedLabel = tag
    }
}
