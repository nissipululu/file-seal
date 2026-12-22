import SwiftUI

@MainActor final class Model: ObservableObject {
    enum Tab { case check, seal }
    enum Checking { case ready, busy(Int, Int), answers([Answer], String), trouble(String) }
    enum Sealing { case ready, form([String]), busy, done([Sealed]), trouble(String) }

    @Published var desk: Desk?
    @Published var tab = Tab.check
    @Published var checking = Checking.ready
    @Published var sealing = Sealing.ready
    @Published var joining = false
    @Published var starting = false
    @Published var example = false
    @Published var trouble: String?
    private var work: Task<Void, Never>?
    private var waitingFiles: [String] = []

    func load() async {
        do { desk = try await Core.state(); trouble = nil } catch { trouble = words(error) }
        if !waitingFiles.isEmpty, desk?.canCheck == true { let f = waitingFiles; waitingFiles = []; check(f) }
    }

    private func words(_ e: Error) -> String { (e as? Trouble)?.words ?? Core.nothing.words }

    /// Files dropped on the icon in the Dock or opened with "Open With" are checked, never opened.
    func received(_ files: [String]) {
        joining = false; tab = .check
        if desk == nil { waitingFiles = files } else if desk?.canCheck == true { check(files) }
    }

    func dropped(_ urls: [URL]) {
        let files = urls.filter(\.isFileURL).map(\.path)
        guard !files.isEmpty else { return }
        if tab == .check { check(files) } else { sealing = .form(files) }
    }

    func check(_ files: [String], example: Bool = false) {
        work?.cancel(); self.example = example; checking = .busy(0, 0)
        work = Task {
            do {
                let r = try await Core.check(files) { n, all in if case .busy = self.checking { self.checking = .busy(n, all) } }
                if !Task.isCancelled { checking = .answers(r.answers, r.summary) }
            } catch { if !Task.isCancelled { checking = .trouble(words(error)) } }
        }
    }

    func stopChecking() { work?.cancel(); checking = .ready }
    func checkAnother() { example = false; checking = .ready }

    /// The file is checked once more at the moment it is opened, so what opens is what was verified.
    func open(_ answer: Answer) {
        Task {
            guard let again = try? await Core.check([answer.file], progress: { _, _ in }), again.answers.count == 1, again.answers[0].good else { check([answer.file]); return }
            NSWorkspace.shared.open(URL(fileURLWithPath: answer.file))
        }
    }

    func seal(_ files: [String], what: String?, madeFor: String, madeBy: String) {
        sealing = .busy
        Task { do { sealing = .done(try await Core.seal(files, what: what, madeFor: madeFor, madeBy: madeBy)) } catch { sealing = .trouble(words(error)) } }
    }

    func practice(_ on: Bool) {
        guard !starting else { return }
        starting = true
        Task {
            do {
                desk = try await Core.practice(on); trouble = nil; tab = .check; checking = .ready; sealing = .ready
                if on, let files = desk?.examples, !files.isEmpty { check(files, example: true) }
            } catch { trouble = words(error) }
            starting = false
        }
    }

    func join(_ line: String, _ department: String) async -> String? {
        do { desk = try await Core.join(line, department); joining = false; checking = .ready; sealing = .ready; return nil } catch { return words(error) }
    }

    func show(_ path: String) { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)]) }

    func choose() {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = true; panel.canChooseFiles = true; panel.canChooseDirectories = tab == .check
        panel.prompt = tab == .check ? "Check" : "Choose"
        if panel.runModal() == .OK { dropped(panel.urls) }
    }
}
