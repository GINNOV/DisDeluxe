import DisDeluxeCore
import SwiftUI

struct EntropyMapView: View {
    @Environment(WorkbenchStore.self) private var store

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if let adf = store.target?.adfInfo {
                    Text("Track Entropy (\(adf.trackCount) tracks)")
                        .font(.headline)

                    let columns = Array(repeating: GridItem(.flexible(), spacing: 4), count: 20)
                    LazyVGrid(columns: columns, spacing: 4) {
                        ForEach(adf.trackEntropy) { track in
                            Button {
                                store.openTrackSlice(startTrack: track.track, count: 1)
                            } label: {
                                VStack(spacing: 2) {
                                    RoundedRectangle(cornerRadius: 3)
                                        .fill(barColor(for: track))
                                        .frame(height: 28)
                                        .overlay(
                                            Text("\(track.track)")
                                                .font(.system(size: 9, design: .monospaced))
                                                .foregroundStyle(.white.opacity(0.9))
                                        )
                                }
                            }
                            .buttonStyle(.plain)
                            .help(String(format: "Track %d — %.2f bits/byte%@", track.track, track.entropy, track.isFiller ? " (filler)" : (track.isBlank ? " (blank)" : "")))
                        }
                    }

                    if !adf.mirroredRuns.isEmpty {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Mirrored Track Ranges")
                                .font(.subheadline.weight(.semibold))
                            ForEach(adf.mirroredRuns) { run in
                                HStack {
                                    Image(systemName: "square.on.square")
                                        .foregroundStyle(DisDeluxeTheme.accentCyan)
                                    Text(run.description)
                                        .font(.system(.caption, design: .monospaced))
                                    Spacer()
                                    Button("Open First") {
                                        store.openTrackSlice(startTrack: run.firstStartTrack, count: run.trackCount)
                                    }
                                    Button("Open Mirror") {
                                        store.openTrackSlice(startTrack: run.secondStartTrack, count: run.trackCount)
                                    }
                                }
                                .padding(10)
                                .background(DisDeluxeTheme.cardFill, in: RoundedRectangle(cornerRadius: 8))
                            }
                        }
                    }
                } else if let target = store.target {
                    let chunkSize = max(512, target.rawBytes.count / 128)
                    let chunkCount = max(1, (target.rawBytes.count + chunkSize - 1) / chunkSize)
                    Text("Byte Entropy (\(chunkSize) B/block)")
                        .font(.headline)

                    HStack(alignment: .bottom, spacing: 2) {
                        ForEach(0..<chunkCount, id: \.self) { idx in
                            let start = idx * chunkSize
                            let end = min(target.rawBytes.count, start + chunkSize)
                            let slice = target.rawBytes.subdata(in: start..<end)
                            let entropy = BinaryRead.shannonEntropy(slice)
                            let addr = target.baseAddress &+ UInt32(start)

                            Button {
                                store.navigate(to: addr)
                                store.activeCanvasTab = .disassembly
                            } label: {
                                RoundedRectangle(cornerRadius: 2)
                                    .fill(entropyColor(entropy))
                                    .frame(maxWidth: .infinity)
                                    .frame(height: max(6, CGFloat(entropy / 8.0) * 160))
                            }
                            .buttonStyle(.plain)
                            .help(String(format: "%@ — %.2f bits/byte", BinaryRead.formatHex(addr), entropy))
                        }
                    }
                    .frame(height: 170, alignment: .bottom)
                    .padding(12)
                    .background(DisDeluxeTheme.wellBackground, in: RoundedRectangle(cornerRadius: 10))
                }
            }
            .padding(16)
        }
        .background(DisDeluxeTheme.backgroundBottom.opacity(0.4))
    }

    private func barColor(for track: TrackEntropy) -> Color {
        if track.isBlank { return Color.white.opacity(0.08) }
        if track.isFiller { return Color.white.opacity(0.18) }
        return entropyColor(track.entropy)
    }

    private func entropyColor(_ entropy: Double) -> Color {
        if entropy > 7.2 { return DisDeluxeTheme.accentOrange }
        if entropy > 5.0 { return DisDeluxeTheme.accentCyan }
        if entropy > 2.0 { return DisDeluxeTheme.accentCyan.opacity(0.55) }
        return Color.white.opacity(0.28)
    }
}
