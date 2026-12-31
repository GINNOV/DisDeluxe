import DisDeluxeCore
import SwiftUI

struct OpenRawSheet: View {
    let url: URL
    let onOpen: (UInt32, UInt32?) -> Void
    let onCancel: () -> Void

    @State private var baseText = "$30000"
    @State private var entryText = "$30000"

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Open Raw Binary")
                .font(.headline)
            Text(url.lastPathComponent)
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary)

            Form {
                TextField("Load address", text: $baseText)
                    .font(.system(.body, design: .monospaced))
                TextField("Entry address", text: $entryText)
                    .font(.system(.body, design: .monospaced))
            }
            .formStyle(.grouped)

            HStack {
                Spacer()
                Button("Cancel", role: .cancel, action: onCancel)
                Button("Open") {
                    let base = BinaryRead.parseHexOrDecimal(baseText) ?? 0x0003_0000
                    let entry = BinaryRead.parseHexOrDecimal(entryText)
                    onOpen(base, entry)
                }
                .buttonStyle(.borderedProminent)
                .tint(DisDeluxeTheme.accentCyan)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(18)
        .frame(width: 380)
    }
}
