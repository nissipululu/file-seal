import SwiftUI

struct Root: View {
    @EnvironmentObject var m: Model
    @State private var over = false

    var body: some View {
        VStack(spacing: 0) {
            top.frame(height: working ? 64 : 44)
            GeometryReader { g in
                // The page is at least as tall as the window, so the place to drop files can take the room that is left.
                ScrollView { page.frame(maxWidth: 640, minHeight: max(0, g.size.height - 56), alignment: .topLeading).padding(.horizontal, 32).padding(.top, 24).padding(.bottom, 32).frame(maxWidth: .infinity) }
            }
            if working, let desk = m.desk { bottom(desk) }
        }
        .frame(minWidth: 640, minHeight: 560).background(Color.canvas).ignoresSafeArea(.container, edges: .top)
        .overlay { if over { RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Color.brand, lineWidth: 3).allowsHitTesting(false) } }
        .dropDestination(for: URL.self) { urls, _ in guard canDrop else { return false }; m.dropped(urls); return true } isTargeted: { over = $0 && canDrop }
        .task { await m.load() }
    }

    private var working: Bool { ["ready", "check"].contains(m.desk?.mode ?? "") && !m.joining }
    private var canDrop: Bool { working && (m.tab == .check || m.desk?.canSeal == true) }

    private var top: some View {
        ZStack {
            Color.clear
            if working {
                HStack(spacing: 4) { tab("Check", .check); tab("Seal", .seal) }.padding(4).background(Capsule(style: .circular).fill(Color.soft))
            }
        }
    }

    private func tab(_ name: String, _ t: Model.Tab) -> some View {
        Button { m.tab = t } label: {
            Text(name).font(.role(.small, .medium)).foregroundStyle(m.tab == t ? Color.ink : .ink2).frame(width: 88, height: 28)
                .background(Capsule(style: .circular).fill(m.tab == t ? Color.white : .clear).shadow(color: .black.opacity(m.tab == t ? 0.08 : 0), radius: 2, y: 1)).contentShape(Capsule(style: .circular))
        }.buttonStyle(.plain).accessibilityAddTraits(m.tab == t ? .isSelected : [])
    }

    @ViewBuilder private var page: some View {
        if let t = m.trouble { VStack(alignment: .leading, spacing: Gap.block) { Heading("File Seal cannot run right now", "No file was checked and no file was sealed."); Trouble2(words: t); Button("Try again") { Task { await m.load() } }.buttonStyle(Pill(main: true)) } }
        else if m.joining { Join() }
        else if let desk = m.desk {
            switch desk.mode {
            case "new": Start()
            case "waiting": Waiting(desk: desk)
            default: if m.tab == .check { Check(desk: desk) } else { SealPage(desk: desk) }
            }
        }
    }

    private func bottom(_ desk: Desk) -> some View {
        HStack(spacing: 4) {
            Words(desk.practice ? "Practice mode. This company exists only on this Mac." : "Set up for " + [desk.department, desk.company].compactMap { $0 }.joined(separator: ", "), .small)
            Spacer(minLength: 12)
            if desk.practice {
                Button("Set up with my company") { m.joining = true }.buttonStyle(Quiet())
                Button("End practice") { m.practice(false) }.buttonStyle(Quiet())
            }
        }.padding(.leading, 24).padding(.trailing, 12).frame(height: 52).overlay(alignment: .top) { Rectangle().fill(Color.edge).frame(height: 1) }
    }
}

struct Start: View {
    @EnvironmentObject var m: Model
    var body: some View {
        VStack(alignment: .leading, spacing: Gap.block) {
            Heading("Know who made a file, and whether anyone changed it", "File Seal checks files before you open them and seals the ones you send. Your files stay on this Mac. There is no account and it works with no internet.")
            Panel {
                Title("See it work first")
                Words("Open a practice company with three copies of one lease: one sealed, one changed afterwards and one that lost its seal.").padding(.top, 8)
                Button(m.starting ? "Getting it ready" : "Show me") { m.practice(true) }.buttonStyle(Pill(main: true)).disabled(m.starting).keyboardShortcut(.defaultAction).padding(.top, 24)
            }
            Button("I have a setup line from my company") { m.joining = true }.buttonStyle(Quiet(beside: true)).padding(.leading, -18).padding(.top, -Gap.near)
        }
    }
}

struct DropPanel: View {
    let title: String, words: String, button: String, action: () -> Void
    var body: some View {
        VStack(spacing: 0) {
            Title(title)
            Words(words).multilineTextAlignment(.center).padding(.top, 8)
            Button(button, action: action).buttonStyle(Pill(main: true)).keyboardShortcut("o").padding(.top, 24)
        }
        .padding(32).frame(maxWidth: .infinity, minHeight: 232, maxHeight: 440)
        .background(RoundedRectangle(cornerRadius: 24, style: .continuous).fill(.white))
        .overlay(RoundedRectangle(cornerRadius: 24, style: .continuous).strokeBorder(Color(0xBFC1CF), style: StrokeStyle(lineWidth: 1.5, dash: [6, 5])))
    }
}

struct Busy: View {
    let words: String; var part: Double?; var stop: (() -> Void)?
    var body: some View {
        Panel {
            Title(words).monospacedDigit()
            GeometryReader { g in Capsule(style: .circular).fill(Color.soft).overlay(alignment: .leading) { Capsule(style: .circular).fill(Color.ink).frame(width: max(10, g.size.width * (part ?? 0.08))) } }.frame(height: 10).padding(.top, 20)
            if let stop { Button("Stop", action: stop).buttonStyle(Pill()).padding(.top, 24) }
        }
    }
}

struct Check: View {
    @EnvironmentObject var m: Model
    let desk: Desk
    var body: some View {
        VStack(alignment: .leading, spacing: Gap.block) {
            switch m.checking {
            case .ready:
                Heading("Check a file before you open it", "See who sealed it and whether anything changed since.")
                if let note = desk.note { Trouble2(words: note) }
                DropPanel(title: "Drop files here", words: "Any kind of file, or a whole folder.", button: "Choose files") { m.choose() }
            case .busy(let n, let all):
                Heading("Checking", "The file is read on this Mac and goes nowhere.")
                Busy(words: all > 1 ? "\(n) of \(all) done" : "Reading the file", part: all > 1 ? Double(n) / Double(all) : nil) { m.stopChecking() }
            case .trouble(let words):
                Heading("Nothing was confirmed", "The check could not run.")
                Trouble2(words: words)
                Button("Try again") { m.checkAnother() }.buttonStyle(Pill(main: true))
            case .answers(let answers, let summary):
                if answers.count == 1 { One(answer: answers[0]) }
                else {
                    Heading(m.example ? "Three copies of one lease" : summary, m.example ? "One is as it was sealed. One had its rent changed afterwards. One was saved again and lost its seal. Click a file to see why." : "Click a file to see why.")
                    if !m.example, let note = desk.note { Trouble2(words: note) }
                    LazyVStack(spacing: 8) { ForEach(answers) { Row(answer: $0) } }
                    Button(m.example ? "Try your own file" : "Check more files") { m.checkAnother() }.buttonStyle(Pill(main: true))
                }
            }
        }
    }
}

/// One file. In this order: the answer, the file it is about, the reason, what to do next. The proof comes under it.
struct One: View {
    @EnvironmentObject var m: Model
    let answer: Answer
    var body: some View {
        VStack(alignment: .leading, spacing: Gap.part) {
            VStack(alignment: .leading, spacing: 0) {
                Display(answer.label, answer.strong)
                Words(answer.name, .lead, .ink, .medium).padding(.top, Gap.near)
                Words(answer.reason, .lead).padding(.top, 8)
                HStack(spacing: 4) {
                    if answer.good { Button("Open the file") { m.open(answer) }.buttonStyle(Pill(main: true)); Button("Check another file") { m.checkAnother() }.buttonStyle(Quiet(beside: true)) }
                    else { Button("Check another file") { m.checkAnother() }.buttonStyle(Pill(main: true)); Button("Show in Finder") { m.show(answer.file) }.buttonStyle(Quiet(beside: true)) }
                }.padding(.top, 24)
            }
            .padding(28).frame(maxWidth: .infinity, alignment: .leading).background(RoundedRectangle(cornerRadius: 24, style: .continuous).fill(answer.ground))
            Why(answer: answer)
        }
    }
}

/// What the seal says, then, kept apart from it, what the words or the picture say. Inside an open row both stand on the row's own panel, with a line between them.
struct Why: View {
    let answer: Answer
    var inRow = false
    @State private var details = false
    var body: some View {
        VStack(alignment: .leading, spacing: inRow ? 20 : Gap.part) {
            if let facts = answer.facts {
                part {
                    Facts(rows: facts)
                    if let more = answer.more {
                        if details { Rule().padding(.vertical, 20); Facts(rows: more) }
                        Button(details ? "Hide details" : "Show details") { details.toggle() }.buttonStyle(Quiet()).padding(.leading, -12).padding(.top, 12).padding(.bottom, -8)
                    }
                }
            }
            if inRow && answer.facts != nil && answer.content != nil { Rule() }
            if let c = answer.content {
                part {
                    Text(c.headline).font(.role(inRow ? .body : .lead, .semibold)).tracking(Role.lead.tracking).foregroundStyle(Color.ink).fixedSize(horizontal: false, vertical: true)
                    Words(c.explain).padding(.top, 8)
                    ForEach(c.where, id: \.self) { Words($0, .body, .ink, .medium).padding(.horizontal, 14).padding(.vertical, 9).background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color.side)).padding(.top, 14) }
                    if let facts = c.facts { Facts(rows: facts).padding(.top, 20) }
                    Rule().padding(.vertical, 16)
                    Words(c.limits, .small)
                }
            }
        }
        #if DRIVE
        .onReceive(NotificationCenter.default.publisher(for: .init("DriveOpen"))) { if $0.object as? String == "details" { details.toggle() } }
        #endif
    }

    @ViewBuilder private func part<C: View>(@ViewBuilder _ content: () -> C) -> some View {
        if inRow { VStack(alignment: .leading, spacing: 0, content: content).frame(maxWidth: .infinity, alignment: .leading) } else { Panel(content: content) }
    }
}

struct Row: View {
    @EnvironmentObject var m: Model
    let answer: Answer
    @State private var open = false
    @State private var over = false
    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button { withAnimation(.easeOut(duration: 0.18)) { open.toggle() } } label: {
                HStack(spacing: 16) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(answer.name).font(.role(.body, .medium)).foregroundStyle(Color.ink).lineLimit(1).truncationMode(.middle)
                        // Closed, one line. Open, the whole reason: what the words match is told below.
                        Text([answer.reason, !open && answer.status == "NO_SEAL" ? answer.content?.headline : nil].compactMap { $0 }.joined(separator: " ")).font(.role(.small)).foregroundStyle(Color.ink2).lineLimit(open ? nil : 1).multilineTextAlignment(.leading)
                    }
                    Spacer(minLength: 8)
                    Badge(answer: answer)
                    Image(systemName: "chevron.down").font(.system(size: 12, weight: .semibold)).foregroundStyle(Color.ink2).rotationEffect(.degrees(open ? 180 : 0))
                }
                .padding(.horizontal, 20).padding(.vertical, 14).frame(minHeight: 72).background(over ? Color.side : .white).contentShape(Rectangle())
            }.buttonStyle(.plain).onHover { over = $0 }.accessibilityElement(children: .combine).accessibilityValue(open ? "Open" : "Closed")
            if open {
                Rule()
                Why(answer: answer, inRow: true).padding(.horizontal, 20).padding(.vertical, 20)
                HStack(spacing: 4) {
                    if answer.good { Button("Open the file") { m.open(answer) }.buttonStyle(Quiet()) }
                    Button("Show in Finder") { m.show(answer.file) }.buttonStyle(Quiet())
                }.padding(.horizontal, 8).padding(.bottom, 12)
            }
        }
        .background(Color.white).clipShape(RoundedRectangle(cornerRadius: 22, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 22, style: .continuous).strokeBorder(Color.edge).allowsHitTesting(false))
        #if DRIVE
        .onReceive(NotificationCenter.default.publisher(for: .init("DriveOpen"))) { if let part = $0.object as? String, answer.name.contains(part) { open.toggle() } }
        #endif
    }
}

struct SealPage: View {
    @EnvironmentObject var m: Model
    let desk: Desk
    var body: some View {
        VStack(alignment: .leading, spacing: Gap.block) {
            if !desk.canSeal {
                Heading("This Mac checks files", "To seal files it needs a department of its own. Your IT department sets that up with one line you paste here.")
                Button("I have a setup line") { m.joining = true }.buttonStyle(Pill(main: true))
            } else {
                switch m.sealing {
                case .ready:
                    Heading("Seal a file before you send it", "You get a sealed copy that shows who made it and whether anyone changed it. Your original is not touched.")
                    if let note = desk.sealNote { Trouble2(words: note) }
                    DropPanel(title: "Drop files here", words: "The sealed copy is saved beside the original.", button: "Choose files") { m.choose() }
                case .form(let files): SealForm(files: files, desk: desk).id(files)
                case .busy: Heading("Sealing", "Making the sealed copy."); Busy(words: "Working")
                case .trouble(let words): Heading("Nothing was sealed", "The originals are as they were."); Trouble2(words: words); Button("Try again") { m.sealing = .ready }.buttonStyle(Pill(main: true))
                case .done(let all): Done(all: all)
                }
            }
        }
    }
}

struct SealForm: View {
    @EnvironmentObject var m: Model
    let files: [String], desk: Desk
    @State private var what = ""
    @State private var madeFor = ""
    @State private var madeBy = ""
    private func blank(_ s: String) -> Bool { s.trimmingCharacters(in: .whitespaces).isEmpty }
    var body: some View {
        VStack(alignment: .leading, spacing: Gap.block) {
            Heading(files.count == 1 ? "What should the seal say?" : "What should the seals say?", files.count == 1 ? (files[0] as NSString).lastPathComponent : "\(files.count) files. Each seal names its own file.")
            Panel {
                VStack(alignment: .leading, spacing: 20) {
                    if files.count == 1 { Field(name: "What it is", text: $what, hint: "Lease summary, 12 Example Street") }
                    Field(name: "Made for", text: $madeFor, hint: "The person or team it is for")
                    Field(name: "Made by", text: $madeBy, hint: "You or your team")
                }
            }
            HStack(spacing: 4) {
                Button(files.count == 1 ? "Seal the file" : "Seal \(files.count) files") { m.seal(files, what: files.count == 1 ? what : nil, madeFor: madeFor, madeBy: madeBy) }
                    .buttonStyle(Pill(main: true)).keyboardShortcut(.defaultAction).disabled(blank(madeFor) || blank(madeBy) || files.count == 1 && blank(what))
                Button("Cancel") { m.sealing = .ready }.buttonStyle(Quiet(beside: true)).keyboardShortcut(.cancelAction)
            }
        }.onAppear { what = ((files[0] as NSString).lastPathComponent as NSString).deletingPathExtension; madeFor = desk.madeFor ?? ""; madeBy = desk.madeBy ?? "" }
    }
}

struct Done: View {
    @EnvironmentObject var m: Model
    let all: [Sealed]
    var body: some View {
        let good = all.filter(\.ok)
        VStack(alignment: .leading, spacing: Gap.block) {
            Heading(good.count == all.count ? (all.count == 1 ? "Sealed" : "All \(all.count) files are sealed") : good.isEmpty ? "Nothing was sealed" : "\(good.count) of \(all.count) files are sealed",
                    good.isEmpty ? "The originals are as they were." : "Send the sealed copy. The original is untouched.")
            LazyVStack(spacing: 8) {
                ForEach(all) { s in
                    Panel(padding: 20) {
                        Words(s.outName ?? s.name, .body, .ink, .medium)
                        if let e = s.error { Words(e, .body, .bad).padding(.top, 4) } else { Words(s.note ?? "Saved beside the original.", .small).padding(.top, 4) }
                    }
                }
            }
            HStack(spacing: 4) {
                if let first = good.first?.out { Button("Show in Finder") { m.show(first) }.buttonStyle(Pill(main: true)); Button("Seal another file") { m.sealing = .ready }.buttonStyle(Quiet(beside: true)) }
                else { Button("Seal another file") { m.sealing = .ready }.buttonStyle(Pill(main: true)) }
            }
        }
    }
}

struct Join: View {
    @EnvironmentObject var m: Model
    @State private var line = ""
    @State private var department = ""
    @State private var plan: Plan?
    @State private var trouble: String?
    @State private var busy = false
    @FocusState private var focus: Bool
    var body: some View {
        VStack(alignment: .leading, spacing: Gap.block) {
            Heading("Paste the line your IT department sent you", "It names your company's folder and the fingerprint that proves it is your company.")
            VStack(alignment: .leading, spacing: Gap.part) {
                TextEditor(text: $line).font(.role(.body)).foregroundStyle(Color.ink).scrollContentBackground(.hidden).focused($focus).frame(height: plan == nil ? 84 : 40).padding(.horizontal, 23).padding(.vertical, 14)   // two lines once it is read, so the button stays in sight
                    .background(RoundedRectangle(cornerRadius: 24, style: .continuous).fill(.white)).overlay(RoundedRectangle(cornerRadius: 24, style: .continuous).strokeBorder(focus ? Color.brand : .line2, lineWidth: focus ? 2 : 1)).accessibilityLabel("Setup line")
                if let plan {
                    Panel {
                        Field(name: "Your department", text: $department, hint: "Marketing Department")
                        Facts(rows: [["Company folder", plan.share + (plan.reachable ? "" : " (cannot be reached right now)")], ["Fingerprint", plan.authority]]).padding(.top, 20)
                        Rule().padding(.vertical, 16)
                        Words("This makes your department's key on this Mac and adds two folders to your home folder, one that seals what you put in it and one that checks what arrives." + (plan.downloads ? " Sealed files in Downloads are checked as well." : "") + (plan.autostart ? " Both start by themselves when you sign in." : ""), .small)
                    }
                }
                if let trouble { Trouble2(words: trouble) }
            }
            HStack(spacing: 4) {
                Button(busy ? "Setting up" : "Set up this Mac") { busy = true; Task { trouble = await m.join(line, department); busy = false } }
                    .buttonStyle(Pill(main: true)).disabled(plan == nil || busy || department.trimmingCharacters(in: .whitespaces).isEmpty)
                Button("Back") { m.joining = false }.buttonStyle(Quiet(beside: true)).keyboardShortcut(.cancelAction)
            }
        }
        .onAppear { focus = true }
        #if DRIVE
        .onReceive(NotificationCenter.default.publisher(for: .init("DrivePaste"))) { line = $0.object as? String ?? "" }
        .onReceive(NotificationCenter.default.publisher(for: .init("DrivePress"))) { department = $0.object as? String ?? ""; busy = true; Task { trouble = await m.join(line, department); busy = false } }
        #endif
        .task(id: line) {
            plan = nil; trouble = nil
            guard !line.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
            try? await Task.sleep(nanoseconds: 350_000_000)
            if Task.isCancelled { return }
            do { let p = try await Core.plan(line); if !Task.isCancelled { plan = p; if department.isEmpty { department = p.department } } }
            catch let t as Trouble { if !Task.isCancelled { trouble = t.words } } catch {}
        }
    }
}

struct Waiting: View {
    @EnvironmentObject var m: Model
    let desk: Desk
    @State private var copied = false
    var body: some View {
        VStack(alignment: .leading, spacing: Gap.block) {
            Heading("Tell your IT department this key", "Read it to them by phone or in person. They approve \(desk.department ?? "your department") with it, and this Mac finishes by itself.")
            Panel {
                Text(desk.key ?? "").font(.system(size: 24, weight: .semibold, design: .monospaced)).foregroundStyle(Color.ink).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                Words("Waiting for their approval. You can close this window.").padding(.top, 16)
            }
            if let note = desk.note { Trouble2(words: note) }
            Button(copied ? "Copied" : "Copy the key") { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(desk.key ?? "", forType: .string); copied = true }.buttonStyle(Pill())
        }
        .task { while !Task.isCancelled { try? await Task.sleep(nanoseconds: 3_000_000_000); if !Task.isCancelled { await m.load() } } }
    }
}
