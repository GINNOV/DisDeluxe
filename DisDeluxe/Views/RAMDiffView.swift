import AppKit
import DisDeluxeCore
import SwiftUI

struct RAMDiffView: View {
    @Environment(WorkbenchStore.self) private var store

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Button("Baseline…") {
                    pickRAMFile { url in store.baselineRAMURL = url }
                }
                .controlSize(.small)
                Text(store.baselineRAMURL?.lastPathComponent ?? "None")
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)

                Button("Compare…") {
                    pickRAMFile { url in store.compareRAMURL = url }
                }
                .controlSize(.small)
                Text(store.compareRAMURL?.lastPathComponent ?? "None")
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)

                Spacer()

                if let report = store.ramDiffReport {
                    Text("\(report.changedByteCount) B changed · \(report.runs.count) runs")
                        .font(.system(.caption, design: .monospaced).weight(.semibold))
                        .foregroundStyle(report.changedByteCount == 0 ? DisDeluxeTheme.statusGreen : DisDeluxeTheme.accentOrange)
                }

                Button("Diff") {
                    if let b = store.baselineRAMURL, let c = store.compareRAMURL {
                        store.runRAMDiff(baseline: b, compare: c)
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(DisDeluxeTheme.accentCyan)
                .controlSize(.small)
                .disabled(store.baselineRAMURL == nil || store.compareRAMURL == nil)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(DisDeluxeTheme.cardFill)

            Divider()

            if let report = store.ramDiffReport {
                if report.runs.isEmpty {
                    Text("No differences across \(report.comparedByteCount) bytes.")
                        .font(.callout)
                        .foregroundStyle(DisDeluxeTheme.statusGreen)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .background(DisDeluxeTheme.wellBackground)
                } else {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 2) {
                            ForEach(report.runs) { run in
                                HStack(alignment: .top, spacing: 12) {
                                    Button(BinaryRead.formatHex(run.address)) {
                                        store.navigate(to: run.address)
                                        store.activeCanvasTab = .disassembly
                                    }
                                    .buttonStyle(.plain)
                                    .foregroundStyle(DisDeluxeTheme.accentCyan)
                                    .frame(width: 72, alignment: .leading)

                                    Text("+\(run.length) B")
                                        .foregroundStyle(.secondary)
                                        .frame(width: 54, alignment: .leading)

                                    Text("\(hexPreview(run.beforeBytes)) → \(hexPreview(run.afterBytes))")
                                        .foregroundStyle(.primary)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .lineLimit(1)

                                    if let label = run.label {
                                        Text(label)
                                            .foregroundStyle(DisDeluxeTheme.statusGreen)
                                    }

                                    ForEach(run.referencingCodeAddresses.prefix(3), id: \.self) { refAddr in
                                        Button(BinaryRead.formatHex(refAddr)) {
                                            store.navigate(to: refAddr)
                                            store.activeCanvasTab = .disassembly
                                        }
                                        .font(.system(.caption2, design: .monospaced))
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 1)
                                        .background(DisDeluxeTheme.accentOrange.opacity(0.16), in: Capsule())
                                        .foregroundStyle(DisDeluxeTheme.accentOrange)
                                        .buttonStyle(.plain)
                                    }
                                }
                                .font(.system(.caption, design: .monospaced))
                                .padding(.horizontal, 12)
                                .padding(.vertical, 3)
                            }
                        }
                        .padding(.vertical, 6)
                    }
                    .background(DisDeluxeTheme.wellBackground)
                }
            } else {
                VStack(spacing: 8) {
                    Image(systemName: "arrow.left.arrow.right")
                        .font(.system(size: 32))
                        .foregroundStyle(DisDeluxeTheme.accentCyan)
                    Text("Select two RAM dumps, bpstate folders, or .uss snapshots")
                        .font(.callout.weight(.semibold))
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(DisDeluxeTheme.wellBackground)
            }
        }
    }

    private func pickRAMFile(completion: @escaping (URL) -> Void) {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url {
            completion(url)
        }
    }

    private func hexPreview(_ data: Data) -> String {
        data.prefix(8).map { String(format: "%02x", $0) }.joined(separator: " ")
    }
}
