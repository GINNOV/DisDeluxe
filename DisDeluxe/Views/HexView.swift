import DisDeluxeCore
import SwiftUI

struct HexView: View {
    @Environment(WorkbenchStore.self) private var store

    private let bytesPerRow = 16

    var body: some View {
        if let target = store.target {
            let rowCount = (target.rawBytes.count + bytesPerRow - 1) / bytesPerRow
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 0) {
                        ForEach(0..<min(rowCount, 4096), id: \.self) { rowIndex in
                            let fileOff = rowIndex * bytesPerRow
                            let addr = target.address(forFileOffset: fileOff) ?? (target.baseAddress &+ UInt32(fileOff))
                            let endOff = min(target.rawBytes.count, fileOff + bytesPerRow)
                            let slice = target.rawBytes.subdata(in: fileOff..<endOff)
                            let isHighlighted = {
                                guard let sel = store.selectedAddress else { return false }
                                return sel >= addr && sel < addr &+ UInt32(bytesPerRow)
                            }()

                            HStack(spacing: 16) {
                                Text(BinaryRead.formatHex(addr))
                                    .foregroundStyle(.secondary)
                                    .frame(width: 76, alignment: .leading)
                                Text(hexString(slice))
                                    .frame(width: 390, alignment: .leading)
                                Text(asciiString(slice))
                                    .foregroundStyle(DisDeluxeTheme.accentCyan.opacity(0.85))
                            }
                            .font(.system(.caption, design: .monospaced))
                            .padding(.horizontal, 12)
                            .padding(.vertical, 2)
                            .background(isHighlighted ? DisDeluxeTheme.selectionFill : .clear)
                            .id(rowIndex)
                            .onTapGesture {
                                store.navigate(to: addr)
                            }
                        }
                    }
                    .padding(.vertical, 6)
                }
                .background(DisDeluxeTheme.wellBackground)
                .onChange(of: store.selectedAddress) { _, newAddr in
                    guard let newAddr, let off = target.fileOffset(forAddress: newAddr) else { return }
                    let targetRow = off / bytesPerRow
                    proxy.scrollTo(targetRow, anchor: .center)
                }
            }
        }
    }

    private func hexString(_ data: Data) -> String {
        let bytes = data.map { String(format: "%02x", $0) }
        return bytes.joined(separator: " ")
    }

    private func asciiString(_ data: Data) -> String {
        String(bytes: data.map { ($0 >= 0x20 && $0 <= 0x7E) ? $0 : 0x2E }, encoding: .ascii) ?? ""
    }
}
