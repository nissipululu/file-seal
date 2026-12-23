import SwiftUI

extension Color {
    init(_ hex: UInt32) { self.init(.sRGB, red: Double(hex >> 16 & 255) / 255, green: Double(hex >> 8 & 255) / 255, blue: Double(hex & 255) / 255) }
    static let ink = Color(0x1E2030), ink2 = Color(0x5C5F75), line = Color(0xEDEDF2), line2 = Color(0xD7D8E1), edge = Color(0xE4E4EB)
    static let canvas = Color(0xF4F4F7), side = Color(0xF6F6F9), soft = Color(0xEAEAF0), brand = Color(0x683D91)
    static let good = Color(0x1C6B45), goodSoft = Color(0xE3F2EA), bad = Color(0x9B2C2C), badSoft = Color(0xFBEDED)
}

/// The order the eye reads in. Five sizes, and no screen uses another (the one exception is the key a person reads out over the phone).
/// display: the one thing this screen says. lead: what it means. title: the name of a part. body: words, fields and buttons. small: labels and the edge of the window.
enum Role {
    case display, title, lead, body, small
    var size: CGFloat { switch self { case .display: return 40; case .title: return 20; case .lead: return 17; case .body: return 15; case .small: return 13 } }
    var tracking: CGFloat { switch self { case .display: return -1.4; case .title: return -0.4; case .lead: return -0.2; case .body, .small: return -0.1 } }
}

/// The closer two things are, the more they belong together: near between a title and its words, part between parts, block between what the screen says and the rest.
enum Gap { static let near: CGFloat = 12, part: CGFloat = 16, block: CGFloat = 28 }

extension Font {
    static func role(_ role: Role, _ weight: Font.Weight = .regular) -> Font {
        if role == .display { return .custom("Inter24pt-SemiBold", fixedSize: role.size) }
        return .custom(weight == .semibold ? "Inter18pt-SemiBold" : weight == .medium ? "Inter18pt-Medium" : "Inter18pt-Regular", fixedSize: role.size)
    }
}

extension String {
    /// A title has a capital on every word. Only first letters change. Sentences and file names never go through here.
    var titled: String { split(separator: " ", omittingEmptySubsequences: false).map { $0.prefix(1).uppercased() + $0.dropFirst() }.joined(separator: " ") }
}

/// The filled one is the next step, and a screen has only one. The outlined one is for a screen where nothing has to be pressed.
struct Pill: ButtonStyle {
    var main = false
    @State private var over = false
    @Environment(\.isEnabled) private var on
    func makeBody(configuration c: Configuration) -> some View {
        c.label.font(.role(.body, .medium)).lineLimit(1).fixedSize()
            .padding(.horizontal, 24).frame(height: 44)
            .foregroundStyle(main ? Color.white : .ink)
            .background(Capsule(style: .circular).fill(main ? (over ? Color(0x34374F) : .ink) : (over ? .side : .white)))
            .overlay(Capsule(style: .circular).strokeBorder(main ? .clear : Color.line2))
            .opacity(on ? 1 : 0.45).scaleEffect(c.isPressed ? 0.98 : 1).contentShape(Capsule(style: .circular))
            .onHover { over = $0 }.animation(.easeOut(duration: 0.12), value: over)
    }
}

/// Every other choice: words only, until the pointer is on it. "beside" is the size that stands next to a filled button.
struct Quiet: ButtonStyle {
    var beside = false
    @State private var over = false
    func makeBody(configuration c: Configuration) -> some View {
        c.label.font(.role(beside ? .body : .small, .medium)).lineLimit(1).fixedSize().foregroundStyle(over ? Color.ink : .ink2)
            .padding(.horizontal, beside ? 18 : 12).frame(height: beside ? 44 : 32)
            .background(Capsule(style: .circular).fill(Color.ink.opacity(c.isPressed ? 0.1 : over ? 0.06 : 0))).contentShape(Capsule(style: .circular)).onHover { over = $0 }
    }
}

struct Panel<Content: View>: View {
    var padding: CGFloat = 28
    @ViewBuilder let content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 0) { content }.padding(padding).frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 24, style: .continuous).fill(.white))
            .overlay(RoundedRectangle(cornerRadius: 24, style: .continuous).strokeBorder(Color.edge))
    }
}

struct Rule: View { var body: some View { Rectangle().fill(Color.line).frame(height: 1) } }

struct Display: View {
    let text: String, color: Color
    init(_ text: String, _ color: Color = .ink) { self.text = text; self.color = color }
    var body: some View { Text(text.titled).font(.role(.display)).tracking(Role.display.tracking).lineSpacing(-3).foregroundStyle(color).fixedSize(horizontal: false, vertical: true).accessibilityAddTraits(.isHeader) }
}

struct Heading: View {
    let title: String, lead: String
    init(_ title: String, _ lead: String) { self.title = title; self.lead = lead }
    var body: some View { VStack(alignment: .leading, spacing: Gap.near) { Display(title); Words(lead, .lead) } }
}

struct Title: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View { Text(text.titled).font(.role(.title, .semibold)).tracking(Role.title.tracking).foregroundStyle(Color.ink).fixedSize(horizontal: false, vertical: true) }
}

struct Words: View {
    let text: String; let role: Role; let color: Color; let weight: Font.Weight
    init(_ text: String, _ role: Role = .body, _ color: Color = .ink2, _ weight: Font.Weight = .regular) { self.text = text; self.role = role; self.color = color; self.weight = weight }
    var body: some View { Text(text).font(.role(role, weight)).tracking(role.tracking).lineSpacing(role.size * 0.3).foregroundStyle(color).textSelection(.enabled).fixedSize(horizontal: false, vertical: true) }
}

/// The answer's own colours. Green is for one answer only, and a refusal is the strongest thing in a list.
extension Answer {
    var strong: Color { good ? .good : status == "NO_SEAL" ? .ink : .bad }
    var ground: Color { good ? .goodSoft : status == "NO_SEAL" ? .soft : .badSoft }
}

struct Badge: View {
    let answer: Answer
    private var refused: Bool { !answer.good && answer.status != "NO_SEAL" }
    var body: some View {
        Text(answer.label.titled).font(.role(.small, .semibold)).lineLimit(1).fixedSize().padding(.horizontal, 12).frame(height: 28)
            .foregroundStyle(refused ? Color.white : answer.strong).background(Capsule(style: .circular).fill(refused ? Color.bad : answer.ground))
    }
}

struct Facts: View {
    let rows: [[String]]
    var body: some View {
        Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 20, verticalSpacing: Gap.near) {
            ForEach(Array(rows.enumerated()), id: \.offset) { _, r in
                if r.count == 2 { GridRow { Text(r[0]).font(.role(.small)).foregroundStyle(Color.ink2).frame(width: 128, alignment: .leading); Words(r[1], .body, .ink, .medium).frame(maxWidth: .infinity, alignment: .leading) } }
            }
        }
    }
}

struct Field: View {
    let name: String; @Binding var text: String; var hint = ""
    @FocusState private var focus: Bool
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(name).font(.role(.small, .medium)).foregroundStyle(Color.ink2)
            TextField("", text: $text, prompt: Text(hint).foregroundColor(Color(0x6B6E84))).textFieldStyle(.plain).font(.role(.body)).foregroundStyle(Color.ink).focused($focus)
                .padding(.horizontal, 14).frame(height: 44).background(RoundedRectangle(cornerRadius: 13, style: .continuous).fill(.white))
                .overlay(RoundedRectangle(cornerRadius: 13, style: .continuous).strokeBorder(focus ? Color.brand : .line2, lineWidth: focus ? 2 : 1)).accessibilityLabel(name)
        }
    }
}

struct Trouble2: View {
    let words: String
    var body: some View { Words(words, .body, .bad, .medium).padding(.horizontal, 20).padding(.vertical, 16).frame(maxWidth: .infinity, alignment: .leading).background(RoundedRectangle(cornerRadius: 16, style: .continuous).fill(Color.badSoft)) }
}
