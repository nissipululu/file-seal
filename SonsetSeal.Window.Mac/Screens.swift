import SwiftUI

struct Root: View {
    @EnvironmentObject var m: Model
    @State private var over = false

    var body: some View {
        VStack(spacing: 0) {
            top.frame(height: 64)
            ScrollView { page.frame(maxWidth: 640, alignment: .leading).padding(.horizontal, 32).padding(.top, 28).padding(.bottom, 40).frame(maxWidth: .infinity) }
            if let desk = m.desk, desk.mode == "ready" || desk.mode == "check" { bottom(desk) }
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
            Text(name).font(.inter(14, .medium)).foregroundStyle(m.tab == t ? Color.ink : .ink2).frame(width: 96, height: 32)
                .background(Capsule(style: .circular).fill(m.tab == t ? Color.white : .clear).shadow(color: .black.opacity(m.tab == t ? 0.08 : 0), radius: 2, y: 1)).contentShape(Capsule(style: .circular))
        }.buttonStyle(.plain).accessibilityAddTraits(m.tab == t ? .isSelected : [])
    }

    @ViewBuilder private var page: some View {
        if let t = m.trouble { VStack(alignment: .leading, spacing: 24) { Heading("File Seal cannot run right now", "No file was checked and no file was sealed."); Trouble2(words: t); Button("Try again") { Task { await m.load() } }.buttonStyle(Pill(main: true)) } }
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
        HStack(spacing: 8) {
            Words(desk.practice ? "Practice mode. This company exists only on this Mac." : "Set up for " + [desk.department, desk.company].compactMap { $0 }.joined(separator: ", "), 13)
            Spacer(minLength: 12)
            if desk.practice {
                Button("Set up with my company") { m.joining = true }.buttonStyle(Quiet())
                Button("End practice") { m.practice(false) }.buttonStyle(Quiet())
            }
        }.padding(.leading, 24).padding(.trailing, 14).frame(height: 52).overlay(alignment: .top) { Rectangle().fill(Color.edge).frame(height: 1) }
    }
}

struct Start: View {
    @EnvironmentObject var m: Model
    var body: some View {
        VStack(alignment: .leading, spacing: 28) {
            Heading("Know who made a file, and whether anyone changed it", "File Seal checks files before you open them and seals the ones you send. Your files stay on this Mac. There is no account and it works with no internet.")
            Panel(padding: 28) {
                Text("See it work first").font(.inter(20, .semibold)).tracking(-0.4).foregroundStyle(Color.ink)
                Words("Open a practice company with three copies of one lease: one sealed, one changed afterwards and one that lost its seal.", 15).padding(.top, 8)
                Button(m.starting ? "Getting it ready" : "Show me") { m.practice(true) }.buttonStyle(Pill(main: true)).disabled(m.starting).keyboardShortcut(.defaultAction).padding(.top, 22)
            }
            Button("I have a setup line from my company") { m.joining = true }.buttonStyle(Quiet()).padding(.leading, -12)
        }
    }
}

struct DropPanel: View {
    let title: String, words: String, button: String, action: () -> Void
    var body: some View {
        VStack(spacing: 0) {
            Text(title).font(.inter(20, .semibold)).tracking(-0.4).foregroundStyle(Color.ink)
            Words(words, 14).multilineTextAlignment(.center).padding(.top, 8)
            Button(button, action: action).buttonStyle(Pill(main: true)).keyboardShortcut("o").padding(.top, 24)
        }
        .padding(40).frame(maxWidth: .infinity, minHeight: 250)
        .background(RoundedRectangle(cornerRadius: 26, style: .continuous).fill(.white))
        .overlay(RoundedRectangle(cornerRadius: 26, style: .continuous).strokeBorder(Color(0xBFC1CF), style: StrokeStyle(lineWidth: 1.5, dash: [6, 5])))
    }
}

struct Busy: View {
    let words: String; var part: Double?; var stop: (() -> Void)?
    var body: some View {
        Panel(padding: 28) {
            Text(words).font(.inter(20, .semibold)).tracking(-0.4).foregroundStyle(Color.ink).monospacedDigit()
            GeometryReader { g in Capsule(style: .circular).fill(Color.soft).overlay(alignment: .leading) { Capsule(style: .circular).fill(Color.ink).frame(width: max(10, g.size.width * (part ?? 0.08))) } }.frame(height: 10).padding(.top, 18)
            if let stop { Button("Stop", action: stop).buttonStyle(Pill()).padding(.top, 22) }
        }
    }
}

struct Check: View {
    @EnvironmentObject var m: Model
    let desk: Desk
    var body: some View {
        VStack(alignment: .leading, spacing: 24) {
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
                    LazyVStack(spacing: 10) { ForEach(answers) { Row(answer: $0) } }
                    Button(m.example ? "Try your own file" : "Check more files") { m.checkAnother() }.buttonStyle(Pill(main: true)).padding(.top, 4)
                }
            }
        }
    }
}

/// One file: the answer is the headline.
struct One: View {
    @EnvironmentObject var m: Model
    let answer: Answer
    var body: some View {
        VStack(alignment: .leading, spacing: 24) {
            VStack(alignment: .leading, spacing: 10) {
                Text(answer.label).font(.inter(40)).tracking(-1.3).foregroundStyle(answer.good ? Color.good : answer.status == "NO_SEAL" ? .ink : .bad).accessibilityAddTraits(.isHeader)
                Words(answer.name, 16, .ink, .medium)
                Words(answer.reason, 16)
            }
            Why(answer: answer)
            HStack(spacing: 12) {
                if answer.good { Button("Open the file") { m.open(answer) }.buttonStyle(Pill(main: true)); Button("Check another file") { m.checkAnother() }.buttonStyle(Pill()) }
                else { Button("Check another file") { m.checkAnother() }.buttonStyle(Pill(main: true)); Button("Show in Finder") { m.show(answer.file) }.buttonStyle(Pill()) }
            }
        }
    }
}

/// What the seal says, then, kept apart from it, what the words or the picture say.
struct Why: View {
    let answer: Answer
    var open = false
    @State private var details = false
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if let facts = answer.facts {
                Panel {
                    Facts(rows: facts)
                    if let more = answer.more {
                        if details { Rectangle().fill(Color.line).frame(height: 1).padding(.vertical, 18); Facts(rows: more) }
                        Button(details ? "Hide details" : "Show details") { details.toggle() }.buttonStyle(Quiet()).padding(.leading, -12).padding(.top, 14).padding(.bottom, -8)
                    }
                }
            }
            if let c = answer.content {
                Panel {
                    Text(c.headline).font(.inter(17, .semibold)).tracking(-0.3).foregroundStyle(Color.ink).fixedSize(horizontal: false, vertical: true)
                    Words(c.explain).padding(.top, 8)
                    ForEach(c.where, id: \.self) { Words($0, 14, .ink, .medium).padding(.horizontal, 14).padding(.vertical, 9).background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color.side)).padding(.top, 10) }
                    if let facts = c.facts { Facts(rows: facts).padding(.top, 18) }
                    Rectangle().fill(Color.line).frame(height: 1).padding(.vertical, 16)
                    Words(c.limits, 13)
                }
            }
        }
    }
}

struct Row: View {
    @EnvironmentObject var m: Model
    let answer: Answer
    @State private var open = false
    @State private var over = false
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Button { withAnimation(.easeOut(duration: 0.18)) { open.toggle() } } label: {
                HStack(spacing: 16) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(answer.name).font(.inter(15, .medium)).foregroundStyle(Color.ink).lineLimit(1).truncationMode(.middle)
                        Text([answer.reason, answer.status == "NO_SEAL" ? answer.content?.headline : nil].compactMap { $0 }.joined(separator: " ")).font(.inter(13)).foregroundStyle(Color.ink2).lineLimit(1)
                    }
                    Spacer(minLength: 8)
                    Label2(answer: answer)
                    Image(systemName: "chevron.down").font(.system(size: 12, weight: .semibold)).foregroundStyle(Color.ink2).rotationEffect(.degrees(open ? 180 : 0))
                }
                .padding(.horizontal, 20).frame(height: 72).background(RoundedRectangle(cornerRadius: 22, style: .continuous).fill(over ? Color.side : .white))
                .overlay(RoundedRectangle(cornerRadius: 22, style: .continuous).strokeBorder(Color.edge)).contentShape(RoundedRectangle(cornerRadius: 22))
            }.buttonStyle(.plain).onHover { over = $0 }.accessibilityElement(children: .combine).accessibilityValue(open ? "Open" : "Closed")
            if open {
                Why(answer: answer)
                HStack(spacing: 4) {
                    if answer.good { Button("Open the file") { m.open(answer) }.buttonStyle(Quiet()) }
                    Button("Show in Finder") { m.show(answer.file) }.buttonStyle(Quiet())
                }.padding(.bottom, 8)
            }
        }
        #if DRIVE
        .onReceive(NotificationCenter.default.publisher(for: .init("DriveOpen"))) { if let part = $0.object as? String, answer.name.contains(part) { open.toggle() } }
        #endif
    }
}

struct SealPage: View {
    @EnvironmentObject var m: Model
    let desk: Desk
    var body: some View {
        VStack(alignment: .leading, spacing: 24) {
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
        VStack(alignment: .leading, spacing: 24) {
            Heading(files.count == 1 ? "What should the seal say?" : "What should the seals say?", files.count == 1 ? (files[0] as NSString).lastPathComponent : "\(files.count) files. Each seal names its own file.")
            Panel {
                VStack(alignment: .leading, spacing: 18) {
                    if files.count == 1 { Field(name: "What it is", text: $what, hint: "Lease summary, 12 Example Street") }
                    Field(name: "Made for", text: $madeFor, hint: "The person or team it is for")
                    Field(name: "Made by", text: $madeBy, hint: "You or your team")
                }
            }
            HStack(spacing: 12) {
                Button(files.count == 1 ? "Seal the file" : "Seal \(files.count) files") { m.seal(files, what: files.count == 1 ? what : nil, madeFor: madeFor, madeBy: madeBy) }
                    .buttonStyle(Pill(main: true)).keyboardShortcut(.defaultAction).disabled(blank(madeFor) || blank(madeBy) || files.count == 1 && blank(what))
                Button("Cancel") { m.sealing = .ready }.buttonStyle(Pill()).keyboardShortcut(.cancelAction)
            }
        }.onAppear { what = ((files[0] as NSString).lastPathComponent as NSString).deletingPathExtension; madeFor = desk.madeFor ?? ""; madeBy = desk.madeBy ?? "" }
    }
}

struct Done: View {
    @EnvironmentObject var m: Model
    let all: [Sealed]
    var body: some View {
        let good = all.filter(\.ok)
        VStack(alignment: .leading, spacing: 24) {
            Heading(good.count == all.count ? (all.count == 1 ? "Sealed" : "All \(all.count) files are sealed") : good.isEmpty ? "Nothing was sealed" : "\(good.count) of \(all.count) files are sealed",
                    good.isEmpty ? "The originals are as they were." : "Send the sealed copy. The original is untouched.")
            LazyVStack(spacing: 10) {
                ForEach(all) { s in
                    Panel(padding: 20) {
                        Words(s.outName ?? s.name, 15, .ink, .medium)
                        if let e = s.error { Words(e, 14, .bad).padding(.top, 4) } else { Words(s.note ?? "Saved beside the original.", 13).padding(.top, 4) }
                    }
                }
            }
            HStack(spacing: 12) {
                if let first = good.first?.out { Button("Show in Finder") { m.show(first) }.buttonStyle(Pill(main: true)) }
                Button("Seal another file") { m.sealing = .ready }.buttonStyle(Pill(main: good.isEmpty))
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
        VStack(alignment: .leading, spacing: 24) {
            Heading("Paste the line your IT department sent you", "It names your company's folder and the fingerprint that proves it is your company.")
            Panel {
                TextEditor(text: $line).font(.inter(14)).foregroundStyle(Color.ink).scrollContentBackground(.hidden).focused($focus).frame(height: 84).padding(8)
                    .background(RoundedRectangle(cornerRadius: 13, style: .continuous).fill(.white)).overlay(RoundedRectangle(cornerRadius: 13, style: .continuous).strokeBorder(focus ? Color.brand : .line2, lineWidth: focus ? 2 : 1)).accessibilityLabel("Setup line")
                if let plan {
                    Field(name: "Your department", text: $department, hint: "Marketing Department").padding(.top, 18)
                    Facts(rows: [["Company folder", plan.share + (plan.reachable ? "" : " (cannot be reached right now)")], ["Fingerprint", plan.authority]]).padding(.top, 20)
                    Words("This makes your department's key on this Mac and adds two folders to your home folder, one that seals what you put in it and one that checks what arrives." + (plan.downloads ? " Sealed files in Downloads are checked as well." : "") + (plan.autostart ? " Both start by themselves when you sign in." : ""), 13).padding(.top, 18)
                }
            }
            if let trouble { Trouble2(words: trouble) }
            HStack(spacing: 12) {
                Button(busy ? "Setting up" : "Set up this Mac") { busy = true; Task { trouble = await m.join(line, department); busy = false } }
                    .buttonStyle(Pill(main: true)).disabled(plan == nil || busy || department.trimmingCharacters(in: .whitespaces).isEmpty)
                Button("Back") { m.joining = false }.buttonStyle(Pill()).keyboardShortcut(.cancelAction)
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
        VStack(alignment: .leading, spacing: 24) {
            Heading("Tell your IT department this key", "Read it to them by phone or in person. They approve \(desk.department ?? "your department") with it, and this Mac finishes by itself.")
            Panel(padding: 28) {
                Text(desk.key ?? "").font(.system(size: 24, weight: .semibold, design: .monospaced)).foregroundStyle(Color.ink).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                Words("Waiting for their approval. You can close this window.", 14).padding(.top, 14)
            }
            if let note = desk.note { Trouble2(words: note) }
            Button(copied ? "Copied" : "Copy the key") { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(desk.key ?? "", forType: .string); copied = true }.buttonStyle(Pill())
        }
        .task { while !Task.isCancelled { try? await Task.sleep(nanoseconds: 3_000_000_000); if !Task.isCancelled { await m.load() } } }
    }
}
