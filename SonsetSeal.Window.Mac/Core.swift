import Foundation

/// The window decides nothing. It asks the File Seal program beside it, shows the answer, and treats a missing, cut off or unexpected answer as "nothing was confirmed".
struct Desk: Decodable {
    var mode = "new", practice = false, canCheck = false, canSeal = false
    var company: String?, department: String?, madeBy: String?, madeFor: String?, key: String?, note: String?, sealNote: String?, examples: [String]?, version: String?
}

struct Answer: Decodable, Identifiable {
    struct Content: Decodable { let headline, explain, limits: String; let `where`: [String]; let facts: [[String]]? }
    let file, name, status: String
    let ok: Bool
    let label, reason: String
    var facts: [[String]]?, more: [[String]]?, content: Content?
    var id: String { file }
    /// Green is shown for exactly one answer: the program says ok, the status is VERIFIED, and it is about the file that was asked about.
    var good: Bool { ok && status == "VERIFIED" }
    /// An answer that contradicts itself is no answer.
    var sound: Bool { ok == (status == "VERIFIED") && ok == (label == "Verified") }

    static func nothing(_ file: String) -> Answer {
        Answer(file: file, name: (file as NSString).lastPathComponent, status: "NOTHING", ok: false, label: "Not checked",
               reason: "The check stopped before it was done with this file. Nothing was confirmed. Check it again.")
    }
}

struct Sealed: Decodable, Identifiable { let file, name: String; let ok: Bool; var out, outName, error, note: String?; var id: String { file } }
struct Plan: Decodable { let share, department, authority: String; let downloads, autostart, reachable: Bool }

private struct Line: Decodable { var error: String?, files: [String]?, done: Bool?, summary: String? }

struct Trouble: Error { let words: String }

enum Core {
    static let program = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/sonsetseal")
    static let nothing = Trouble(words: "File Seal could not finish this. Nothing was confirmed. Try again, and if it keeps happening, install File Seal again.")

    /// Runs the program and hands over every line as it arrives. File names go in as separate words after "--", never through a shell.
    private static func ask(_ words: [String], files: [String] = [], each: (Data) throws -> Void) async throws {
        let p = Process(), out = Pipe()
        p.executableURL = program
        p.arguments = ["window"] + words + (files.isEmpty ? [] : ["--"] + files)
        p.standardInput = FileHandle.nullDevice; p.standardOutput = out; p.standardError = FileHandle.nullDevice
        do { try p.run() } catch { throw nothing }
        try await withTaskCancellationHandler {
            defer { if p.isRunning { p.terminate() } }
            for try await text in out.fileHandleForReading.bytes.lines {
                let data = Data(text.utf8)
                guard let line = try? JSONDecoder().decode(Line.self, from: data) else { throw nothing }
                if let error = line.error, line.files == nil, !text.contains("\"file\":") { throw Trouble(words: error) }
                try each(data)
            }
            try Task.checkCancellation()
        } onCancel: { p.terminate() }
    }

    private static func one<T: Decodable>(_ type: T.Type, _ words: [String]) async throws -> T {
        var last: T?
        try await ask(words) { last = try? JSONDecoder().decode(T.self, from: $0) }
        guard let last else { throw nothing }
        return last
    }

    static func state() async throws -> Desk { try await one(Desk.self, ["state"]) }
    static func practice(_ on: Bool) async throws -> Desk { try await one(Desk.self, [on ? "practice" : "stop-practice"]) }
    static func plan(_ line: String) async throws -> Plan { try await one(Plan.self, ["read-line", "--line", line]) }
    static func join(_ line: String, _ department: String) async throws -> Desk { try await one(Desk.self, ["join", "--line", line, "--department", department]) }

    /// Every file asked about gets an answer. One that has none when the program ends is "not checked", never left out.
    static func check(_ files: [String], progress: @MainActor @escaping (Int, Int) -> Void) async throws -> (answers: [Answer], summary: String) {
        var asked: [String] = [], answers: [Answer] = [], summary = "", done = false
        do {
            try await ask(["check"], files: files) { data in
                let line = try JSONDecoder().decode(Line.self, from: data)
                if let list = line.files { asked = list }
                else if line.done == true { done = true; summary = line.summary ?? "" }
                else {
                    let answer = try JSONDecoder().decode(Answer.self, from: data)
                    guard answers.count < asked.count, answer.file == asked[answers.count], answer.sound else { throw nothing }
                    answers.append(answer)
                }
                let (n, all) = (answers.count, asked.count)
                Task { @MainActor in progress(n, all) }
            }
        } catch is CancellationError { throw CancellationError() }
        catch let trouble as Trouble { if asked.isEmpty { throw trouble } }
        catch { if asked.isEmpty { throw nothing } }
        guard !asked.isEmpty else { throw nothing }
        if answers.count < asked.count || !done {
            answers += asked.dropFirst(answers.count).map(Answer.nothing)
            summary = "The check stopped early"
        }
        return (answers, summary)
    }

    static func seal(_ files: [String], what: String?, madeFor: String, madeBy: String) async throws -> [Sealed] {
        var results: [Sealed] = []
        var words = ["seal", "--made-for", madeFor, "--made-by", madeBy]
        if let what, !what.isEmpty { words += ["--what", what] }
        try await ask(words, files: files) { data in if let s = try? JSONDecoder().decode(Sealed.self, from: data) { results.append(s) } }
        let answered = Set(results.map(\.file))
        return results + files.filter { !answered.contains($0) }.map { Sealed(file: $0, name: ($0 as NSString).lastPathComponent, ok: false, error: "This file was not sealed. Try again.") }
    }
}
