import DisDeluxeCore
import SwiftUI

struct DisassemblyCanvasView: View {
    @Environment(WorkbenchStore.self) private var store

    var body: some View {
        let rows = store.filteredRows
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(rows) { row in
                        ListingRowView(
                            row: row,
                            isSelected: store.selectedAddress == row.address
                        )
                        .id(row.address)
                        .contentShape(Rectangle())
                        .onTapGesture {
                            store.navigate(to: row.address)
                        }
                    }
                }
                .padding(.vertical, 6)
            }
            .background(DisDeluxeTheme.wellBackground)
            .onChange(of: store.selectedAddress) { _, newAddr in
                guard let newAddr else { return }
                withAnimation(.easeInOut(duration: 0.12)) {
                    proxy.scrollTo(newAddr, anchor: .center)
                }
            }
            .onKeyPress { press in
                handleKeyPress(press)
            }
        }
    }

    private func handleKeyPress(_ press: KeyPress) -> KeyPress.Result {
        switch press.characters.lowercased() {
        case "c":
            store.reclassifySelected(to: .code)
            return .handled
        case "d":
            store.reclassifySelected(to: .dataByte)
            return .handled
        case "t":
            store.reclassifySelected(to: .text)
            return .handled
        case "j":
            store.reclassifySelected(to: .jumpTable)
            return .handled
        case "p":
            store.reclassifySelected(to: .copperList)
            return .handled
        default:
            if press.key == .escape {
                store.goBack()
                return .handled
            }
            if press.key == .space, let addr = store.selectedAddress,
               let xrefs = store.listing?.xrefsFrom[addr],
               let firstTarget = xrefs.first?.to {
                store.navigate(to: firstTarget)
                return .handled
            }
            return .ignored
        }
    }
}

private struct ListingRowView: View {
    let row: ListingRow
    let isSelected: Bool

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Text(BinaryRead.formatHex(row.address))
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary)
                .frame(width: 72, alignment: .leading)

            Text(hexBytes)
                .font(.system(.caption2, design: .monospaced))
                .foregroundStyle(.secondary.opacity(0.75))
                .frame(width: 148, alignment: .leading)
                .lineLimit(1)

            rowContent
                .frame(maxWidth: .infinity, alignment: .leading)

            if !row.hardwareTags.isEmpty {
                HStack(spacing: 4) {
                    ForEach(row.hardwareTags, id: \.self) { tag in
                        Text(tag.rawValue)
                            .font(.system(size: 10, weight: .semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(DisDeluxeTheme.accentCyan.opacity(0.16), in: Capsule())
                            .foregroundStyle(DisDeluxeTheme.accentCyan)
                    }
                }
            }

            if row.hasUnresolvedIndirect {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(DisDeluxeTheme.accentOrange)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 2)
        .background(isSelected ? DisDeluxeTheme.selectionFill : .clear)
    }

    private var hexBytes: String {
        row.bytes.prefix(8).map { String(format: "%02x", $0) }.joined(separator: " ")
    }

    @ViewBuilder
    private var rowContent: some View {
        switch row.kind {
        case .banner(let text):
            Text("; \(text)")
                .font(.system(.caption, design: .monospaced).italic())
                .foregroundStyle(DisDeluxeTheme.accentOrange)
        case .label(let name):
            Text("\(name):")
                .font(.system(.callout, design: .monospaced).weight(.bold))
                .foregroundStyle(DisDeluxeTheme.accentCyan)
        case .instruction(let op, let operands, let hwNote, let isCanonical):
            HStack(spacing: 8) {
                Text(op)
                    .font(.system(.callout, design: .monospaced).weight(.semibold))
                    .foregroundStyle(isCanonical ? .primary : DisDeluxeTheme.accentOrange)
                    .frame(width: 78, alignment: .leading)
                Text(operands)
                    .font(.system(.callout, design: .monospaced))
                    .foregroundStyle(.primary.opacity(0.92))
                if let hwNote {
                    Text("; \(hwNote)")
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(DisDeluxeTheme.accentCyan.opacity(0.85))
                }
                if let comment = row.comment {
                    Text("; \(comment)")
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(DisDeluxeTheme.statusGreen.opacity(0.85))
                }
            }
        case .dataLine(let directive, let values, let ascii):
            HStack(spacing: 8) {
                Text(directive)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .frame(width: 48, alignment: .leading)
                Text(values)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary.opacity(0.95))
                Text(ascii)
                    .font(.system(.caption2, design: .monospaced))
                    .foregroundStyle(.tertiary)
                if let comment = row.comment {
                    Text("; \(comment)")
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(DisDeluxeTheme.statusGreen.opacity(0.85))
                }
            }
        case .textLine(let text):
            Text("dc.b \"\(text)\"")
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(DisDeluxeTheme.statusGreen.opacity(0.9))
        case .copperLine(let mnemonic, let detail, let colorRGB12):
            HStack(spacing: 8) {
                Text(mnemonic)
                    .font(.system(.callout, design: .monospaced).weight(.semibold))
                    .foregroundStyle(DisDeluxeTheme.accentOrange)
                    .frame(width: 56, alignment: .leading)
                Text(detail)
                    .font(.system(.callout, design: .monospaced))
                if let rgb = colorRGB12 {
                    RoundedRectangle(cornerRadius: 3)
                        .fill(DisDeluxeTheme.color(fromRGB12: rgb))
                        .frame(width: 14, height: 14)
                        .overlay(RoundedRectangle(cornerRadius: 3).stroke(.white.opacity(0.35), lineWidth: 0.5))
                }
            }
        }
    }
}
