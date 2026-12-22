import SwiftUI

extension Color {
    init(_ hex: UInt32) { self.init(.sRGB, red: Double(hex >> 16 & 255) / 255, green: Double(hex >> 8 & 255) / 255, blue: Double(hex & 255) / 255) }
    static let ink = Color(0x1E2030), ink2 = Color(0x5C5F75), line = Color(0xEDEDF2), line2 = Color(0xD7D8E1), edge = Color(0xE4E4EB)
    static let canvas = Color(0xF4F4F7), side = Color(0xF6F6F9), soft = Color(0xEAEAF0), brand = Color(0x683D91)
    static let good = Color(0x1C6B45), goodSoft = Color(0xE3F2EA), bad = Color(0x9B2C2C), badSoft = Color(0xFBEDED)
}

extension Font {
    static func inter(_ size: CGFloat, _ weight: Font.Weight = .regular) -> Font {
        if size >= 22 { return .custom("Inter24pt-SemiBold", fixedSize: size) }
        return .custom(weight == .semibold ? "Inter18pt-SemiBold" : weight == .medium ? "Inter18pt-Medium" : "Inter18pt-Regular", fixedSize: size)
    }
}

struct Pill: ButtonStyle {
    var main = false
    @State private var over = false
    @Environment(\.isEnabled) private var on
    func makeBody(configuration c: Configuration) -> some View {
        c.label.font(.inter(15, .medium)).lineLimit(1).fixedSize()
            .padding(.horizontal, 22).frame(height: 44)
            .foregroundStyle(main ? Color.white : .ink)
            .background(Capsule(style: .circular).fill(main ? (over ? Color(0x34374F) : .ink) : (over ? .side : .white)))
            .overlay(Capsule(style: .circular).strokeBorder(main ? .clear : Color.line2))
            .opacity(on ? 1 : 0.45).scaleEffect(c.isPressed ? 0.98 : 1).contentShape(Capsule(style: .circular))
            .onHover { over = $0 }.animation(.easeOut(duration: 0.12), value: over)
    }
}

struct Quiet: ButtonStyle {
    @State private var over = false
    func makeBody(configuration c: Configuration) -> some View {
        c.label.font(.inter(14, .medium)).foregroundStyle(over ? Color.ink : .ink2)
            .padding(.horizontal, 12).frame(height: 32).background(Capsule(style: .circular).fill(over ? Color.soft : .clear)).contentShape(Capsule(style: .circular)).onHover { over = $0 }
    }
}

struct Panel<Content: View>: View {
    var padding: CGFloat = 24
    @ViewBuilder let content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 0) { content }.padding(padding).frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 24, style: .continuous).fill(.white))
            .overlay(RoundedRectangle(cornerRadius: 24, style: .continuous).strokeBorder(Color.edge))
    }
}

struct Heading: View {
    let title: String, lead: String
    init(_ title: String, _ lead: String) { self.title = title; self.lead = lead }
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title).font(.inter(34)).tracking(-1).lineSpacing(-2).foregroundStyle(Color.ink).fixedSize(horizontal: false, vertical: true).accessibilityAddTraits(.isHeader)
            Words(lead, 16)
        }
    }
}

struct Words: View {
    let text: String; let size: CGFloat; let color: Color; let weight: Font.Weight
    init(_ text: String, _ size: CGFloat = 14, _ color: Color = .ink2, _ weight: Font.Weight = .regular) { self.text = text; self.size = size; self.color = color; self.weight = weight }
    var body: some View { Text(text).font(.inter(size, weight)).tracking(-0.1).lineSpacing(size * 0.32).foregroundStyle(color).textSelection(.enabled).fixedSize(horizontal: false, vertical: true) }
}

struct Label2: View {
    let answer: Answer
    var body: some View {
        Text(answer.label).font(.inter(13, .semibold)).lineLimit(1).fixedSize().padding(.horizontal, 12).frame(height: 28)
            .foregroundStyle(tone.0).background(Capsule(style: .circular).fill(tone.1))
    }
    private var tone: (Color, Color) { answer.good ? (.good, .goodSoft) : answer.status == "NO_SEAL" ? (.ink, .soft) : (.bad, .badSoft) }
}

struct Facts: View {
    let rows: [[String]]
    var body: some View {
        Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 24, verticalSpacing: 10) {
            ForEach(Array(rows.enumerated()), id: \.offset) { _, r in
                if r.count == 2 { GridRow { Text(r[0]).font(.inter(14)).foregroundStyle(Color.ink2).frame(width: 130, alignment: .leading); Words(r[1], 14, .ink, .medium).frame(maxWidth: .infinity, alignment: .leading) } }
            }
        }
    }
}

struct Field: View {
    let name: String; @Binding var text: String; var hint = ""
    @FocusState private var focus: Bool
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(name).font(.inter(14, .medium)).foregroundStyle(Color.ink)
            TextField("", text: $text, prompt: Text(hint).foregroundColor(Color(0x8B8D9F))).textFieldStyle(.plain).font(.inter(15)).foregroundStyle(Color.ink).focused($focus)
                .padding(.horizontal, 14).frame(height: 44).background(RoundedRectangle(cornerRadius: 13, style: .continuous).fill(.white))
                .overlay(RoundedRectangle(cornerRadius: 13, style: .continuous).strokeBorder(focus ? Color.brand : .line2, lineWidth: focus ? 2 : 1)).accessibilityLabel(name)
        }
    }
}

struct Trouble2: View {
    let words: String
    var body: some View { Words(words, 14, .bad, .medium).padding(.horizontal, 18).padding(.vertical, 14).frame(maxWidth: .infinity, alignment: .leading).background(RoundedRectangle(cornerRadius: 16, style: .continuous).fill(Color.badSoft)) }
}
