import SwiftUI

enum DisDeluxeTheme {
    static let backgroundTop = Color(red: 0.06, green: 0.05, blue: 0.13)
    static let backgroundBottom = Color(red: 0.03, green: 0.08, blue: 0.16)
    static let wellBackground = Color(red: 0.03, green: 0.04, blue: 0.08)
    static let accentCyan = Color(red: 0.20, green: 0.85, blue: 0.95)
    static let accentOrange = Color(red: 1.00, green: 0.48, blue: 0.20)
    static let statusGreen = Color(red: 0.22, green: 0.84, blue: 0.45)
    static let statusRed = Color(red: 0.96, green: 0.30, blue: 0.34)
    static let cardFill = Color.white.opacity(0.05)
    static let cardStroke = Color.white.opacity(0.11)
    static let selectionFill = Color(red: 0.20, green: 0.85, blue: 0.95).opacity(0.18)

    static var backgroundGradient: LinearGradient {
        LinearGradient(colors: [backgroundTop, backgroundBottom], startPoint: .top, endPoint: .bottom)
    }

    static func color(fromRGB12 rgb: UInt16) -> Color {
        let r = Double((rgb >> 8) & 0xF) / 15.0
        let g = Double((rgb >> 4) & 0xF) / 15.0
        let b = Double(rgb & 0xF) / 15.0
        return Color(red: r, green: g, blue: b)
    }
}

struct DisDeluxeBackground: View {
    var body: some View {
        ZStack {
            DisDeluxeTheme.backgroundGradient
            RadialGradient(
                colors: [DisDeluxeTheme.accentCyan.opacity(0.08), .clear],
                center: .topTrailing,
                startRadius: 20,
                endRadius: 520
            )
            RadialGradient(
                colors: [DisDeluxeTheme.accentOrange.opacity(0.06), .clear],
                center: .bottomLeading,
                startRadius: 20,
                endRadius: 460
            )
        }
        .ignoresSafeArea()
        .allowsHitTesting(false)
    }
}

struct RoundTripBadge: View {
    let state: RoundTripState

    var body: some View {
        HStack(spacing: 6) {
            Circle()
                .fill(color)
                .frame(width: 8, height: 8)
            Text(label)
                .font(.caption.weight(.semibold))
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(color.opacity(0.16), in: Capsule())
        .overlay(Capsule().stroke(color.opacity(0.45), lineWidth: 1))
    }

    private var color: Color {
        switch state {
        case .idle: .secondary
        case .verifying: DisDeluxeTheme.accentOrange
        case .matched: DisDeluxeTheme.statusGreen
        case .failed: DisDeluxeTheme.statusRed
        }
    }

    private var label: String {
        switch state {
        case .idle: "Not verified"
        case .verifying: "Verifying…"
        case .matched(let result): "Byte-exact (\(result.durationMs) ms)"
        case .failed(let result): result.mismatchCount > 0 ? "\(result.mismatchCount) mismatch\(result.mismatchCount == 1 ? "" : "es")" : "Build failed"
        }
    }
}
