import DisDeluxeCore
import SwiftUI

struct BottomDrawerView: View {
    @Environment(WorkbenchStore.self) private var store
    @State private var vAmigaCommandText: String = ""

    var body: some View {
        @Bindable var store = store

        VStack(spacing: 0) {
            HStack {
                Picker("Drawer", selection: $store.activeDrawerTab) {
                    ForEach(DrawerTab.allCases) { tab in
                        Text(tab.rawValue).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: 340)

                Spacer()

                Button {
                    store.showBottomDrawer = false
                } label: {
                    Image(systemName: "xmark")
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .background(DisDeluxeTheme.cardFill)

            Divider()

            switch store.activeDrawerTab {
            case .roundTrip:
                roundTripPane
            case .issues:
                issuesPane
            case .vamiga:
                vAmigaPane
            }
        }
        .background(DisDeluxeTheme.wellBackground)
    }

    @ViewBuilder
    private var roundTripPane: some View {
        switch store.roundTripState {
        case .idle:
            Text("Run Verify (⌘B) to reassemble with vasmm68k_mot -no-opt and compare SHA-256.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .verifying:
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("Assembling and comparing bytes…")
                    .font(.caption)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .matched(let result):
            VStack(alignment: .leading, spacing: 6) {
                Label("Byte-exact match — \(result.originalByteCount) bytes in \(result.durationMs) ms", systemImage: "checkmark.circle.fill")
                    .foregroundStyle(DisDeluxeTheme.statusGreen)
                    .font(.callout.weight(.semibold))
                Text("SHA-256: \(result.reassembledSHA256)")
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
            }
            .padding(12)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        case .failed(let result):
            ScrollView {
                VStack(alignment: .leading, spacing: 6) {
                    if !result.vasmOutput.isEmpty {
                        Text(result.vasmOutput)
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(DisDeluxeTheme.statusRed)
                            .padding(.bottom, 4)
                    }
                    ForEach(result.mismatches) { m in
                        Button {
                            store.navigate(to: m.address)
                        } label: {
                            HStack(spacing: 12) {
                                Text(BinaryRead.formatHex(m.address))
                                    .foregroundStyle(DisDeluxeTheme.accentCyan)
                                Text(String(format: "exp %02x  act %@", m.expected, m.actual.map { String(format: "%02x", $0) } ?? "EOF"))
                                    .foregroundStyle(DisDeluxeTheme.statusRed)
                                if let line = m.sourceLine {
                                    Text("L\(line)")
                                        .foregroundStyle(.secondary)
                                }
                                Text(m.sourceText ?? "")
                                    .foregroundStyle(.primary.opacity(0.85))
                                    .lineLimit(1)
                                Spacer()
                            }
                            .font(.system(.caption, design: .monospaced))
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(10)
            }
        }
    }

    private var issuesPane: some View {
        let issues = store.listing?.issues ?? []
        if issues.isEmpty {
            return AnyView(
                Text("No annotation or control-flow issues.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            )
        }
        return AnyView(
            ScrollView {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(issues) { issue in
                        Button {
                            store.navigate(to: issue.address)
                        } label: {
                            HStack(spacing: 10) {
                                Text(BinaryRead.formatHex(issue.address))
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(DisDeluxeTheme.accentOrange)
                                Text(issue.kind.displayName)
                                    .font(.caption.weight(.semibold))
                                Text(issue.message)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Spacer()
                            }
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(10)
            }
        )
    }

    private var vAmigaPane: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                HStack(spacing: 5) {
                    Circle()
                        .fill(store.vAmigaBusy ? DisDeluxeTheme.accentOrange : (store.vAmigaConnected ? DisDeluxeTheme.accentCyan : .secondary))
                        .frame(width: 8, height: 8)
                    Text(store.vAmigaBusy ? "Executing" : (store.vAmigaConnected ? "Connected" : "Disconnected"))
                        .font(.caption.weight(.semibold))
                }
                .frame(width: 100, alignment: .leading)

                Button("Connect") { store.connectVAmiga() }
                    .disabled(store.vAmigaBusy)
                Button("Pause") { store.sendVAmigaCommand("amiga pause") }
                    .disabled(store.vAmigaBusy || !store.vAmigaConnected)
                Button("Run") { store.sendVAmigaCommand("amiga run") }
                    .disabled(store.vAmigaBusy || !store.vAmigaConnected)
                Button("CPU") { store.sendVAmigaCommand("r cpu") }
                    .disabled(store.vAmigaBusy || !store.vAmigaConnected)
                Button("Step") { store.sendVAmigaCommand("s") }
                    .disabled(store.vAmigaBusy || !store.vAmigaConnected)
                Button("Disconnect") { store.disconnectVAmiga() }
                    .disabled(!store.vAmigaConnected)

                Spacer()

                TextField("r cpu", text: $vAmigaCommandText)
                    .font(.system(.caption, design: .monospaced))
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 180)
                    .onSubmit {
                        let cmd = vAmigaCommandText
                        vAmigaCommandText = ""
                        store.sendVAmigaCommand(cmd)
                    }
                    .disabled(store.vAmigaBusy)
            }
            .controlSize(.small)
            .padding(.horizontal, 10)
            .padding(.vertical, 6)

            if let cpu = store.vAmigaCPU {
                HStack(spacing: 12) {
                    Button(String(format: "PC $%06X", cpu.pc)) {
                        store.navigate(to: cpu.pc)
                        store.activeCanvasTab = .disassembly
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(DisDeluxeTheme.accentCyan)
                    Text(String(format: "SR $%04X", cpu.sr))
                    Text("D0–D3: " + cpu.dataRegisters.prefix(4).map { String(format: "%08X", $0) }.joined(separator: " "))
                        .foregroundStyle(.secondary)
                    Text("A7: " + String(format: "%08X", cpu.addressRegisters.last ?? 0))
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .font(.system(.caption2, design: .monospaced))
                .padding(.horizontal, 10)
                .padding(.vertical, 3)
                .background(DisDeluxeTheme.cardFill)
            }

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(store.vAmigaRecords.reversed()) { rec in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack {
                                Text("> \(rec.command)")
                                    .foregroundStyle(DisDeluxeTheme.accentCyan)
                                Spacer()
                                Text("\(rec.durationMs) ms")
                                    .foregroundStyle(.secondary)
                            }
                            if let err = rec.error {
                                Text(err)
                                    .foregroundStyle(DisDeluxeTheme.statusRed)
                            } else if !rec.response.isEmpty {
                                Text(rec.response)
                                    .foregroundStyle(.primary.opacity(0.9))
                                    .textSelection(.enabled)
                            }
                        }
                        .font(.system(.caption2, design: .monospaced))
                        .padding(6)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(DisDeluxeTheme.cardFill, in: RoundedRectangle(cornerRadius: 6))
                    }
                }
                .padding(8)
            }
        }
    }
}
