using System.Text.Json.Nodes;
using SonsetSeal;
using SonsetSeal.Content;

/// <summary>The answers a window shows. The window decides nothing, so what is proved here is what a person sees.</summary>
static class DeskTests
{
    public static readonly List<string> Said = [];

    public static void Run(Action<string, bool, string> expect, string tempRoot, DateTimeOffset now, Func<string[], (int Code, string Out, string Err)> cli)
    {
        void Expect(string name, bool ok, string detail = "") => expect(name, ok, detail);
        var root = Path.Combine(tempRoot, "desk"); Directory.CreateDirectory(root);
        string F(string n) => Path.Combine(root, n);
        var home = F("home");
        (int Code, List<JsonObject> Lines) Ask(string where, params string[] words)
        {
            var (code, text, _) = cli(["window", words[0], "--home", where, .. words[1..]]);
            var lines = text.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => (JsonObject)JsonNode.Parse(l)!).ToList();
            foreach (var l in lines) foreach (var k in new[] { "error", "note", "label", "reason", "summary" }) if (l[k] is JsonValue v) Said.Add((string)v!);
            return (code, lines);
        }
        string? S(JsonObject o, string k) => (string?)o[k];
        List<JsonObject> Answers(List<JsonObject> lines) => lines.Where(l => l["file"] != null).ToList();

        // ================================================================ nothing set up
        var (code0, state) = Ask(home, "state");
        Expect("400 a computer with nothing on it says so, and that it can check and seal nothing", code0 == 0 && S(state[0], "mode") == "new" && !(bool)state[0]["canCheck"]! && !(bool)state[0]["canSeal"]!);
        File.WriteAllText(F("note.txt"), "The boiler was serviced on December 20.");
        var (code1, refused) = Ask(home, "check", F("note.txt"));
        Expect("401 a check there is refused and confirms nothing", code1 == 2 && refused.Count == 1 && S(refused[0], "error")!.Contains("not set up"));

        // ================================================================ the practice company
        var (code2, started) = Ask(home, "practice");
        Expect("402 the practice company is ready at once and says it is practice", code2 == 0 && S(started[0], "mode") == "ready" && (bool)started[0]["practice"]! && (bool)started[0]["canSeal"]!, started[0].ToJsonString());
        var examples = started[0]["examples"]!.AsArray().Select(e => (string)e!).ToArray();
        var (code3, shown) = Ask(home, ["check", .. examples]); var a = Answers(shown);
        Expect("403 the three example leases read Verified, Do not open and No seal", code3 == 1 && string.Join("|", a.Select(x => S(x, "label"))) == "Verified|Do not open|No seal", string.Join(", ", a.Select(x => S(x, "label"))));
        Expect("404 the changed one names the paragraph, and carries none of the seal's details", a[1]["facts"] == null && a[1]["content"]!["facts"] == null && a[1]["content"]!["where"]!.ToJsonString().Contains("paragraph 2 changed"), a[1].ToJsonString());
        Expect("405 the one that lost its seal is recognised, and still not ok", !(bool)a[2]["ok"]! && a[2]["facts"] == null && ((string)a[2]["content"]!["headline"]!).Contains("match a sealed document") && ((string)a[2]["content"]!["limits"]!).Contains("not a verification"));
        Expect("406 only the untouched one is ok, and ok always goes with VERIFIED and the word Verified", a.All(x => (bool)x["ok"]! == (S(x, "status") == "VERIFIED") && (bool)x["ok"]! == (S(x, "label") == "Verified")));
        Expect("407 every file asked about gets its own answer, in the order the list gave them", shown[0]["files"]!.AsArray().Select(f => (string)f!).SequenceEqual(a.Select(x => S(x, "file")!)) && (bool)shown[^1]["done"]! && S(shown[^1], "summary") == "1 of 3 verified");
        Expect("408 dates are in this computer's own time, in words", ((string)a[0]["facts"]![1]![1]!).EndsWith("local time") || ((string)a[0]["facts"]![1]![1]!).EndsWith("UTC"));
        Expect("409 the practice key is a file in its own folder and nothing starts at login", Directory.GetFiles(home, "key.pem", SearchOption.AllDirectories).Length == 1 && Boxes.LoginItemsFor(Path.Combine(home, "practice", "department")).Count == 0);
        var stranger = TrustPolicy.FromFolder(new Home(Path.Combine(home, "practice", "issuer")).Trust, now);
        Expect("410 the practice seal really is that company's own seal", Checker.Check(examples[0], stranger, now).Ok);

        // ================================================================ sealing one file
        var (code4, sealedOnce) = Ask(home, "seal", F("note.txt"), "--what", "Boiler service note", "--made-for", "Leasing team");
        var made = S(sealedOnce[0], "out")!;
        Expect("411 a file is sealed beside the original, and the original keeps its bytes", code4 == 0 && made == F("note.txt.sealed.zip") && File.ReadAllText(F("note.txt")) == "The boiler was serviced on December 20.");
        var first = File.ReadAllBytes(made);
        var again = S(Ask(home, "seal", F("note.txt")).Lines[0], "out")!;
        Expect("412 sealing it again makes a second copy and never replaces the first", again == F("note.txt.sealed 2.zip") && File.ReadAllBytes(made).SequenceEqual(first));
        var (code5, checkedNote) = Ask(home, "check", made);
        Expect("413 what was typed is what the check shows", code5 == 0 && checkedNote[1]["facts"]!.ToJsonString() is var facts && facts.Contains("Boiler service note") && facts.Contains("Leasing team"));
        File.WriteAllBytes(F("bent.sealed.txt"), [.. "X"u8, .. first]);
        var (code6, mixed) = Ask(home, "seal", made, F("bent.sealed.txt"), F("nothere.txt"), root, F("note.txt")); var m = Answers(mixed);
        Expect("414 a file that is sealed and genuine is not sealed twice", !(bool)m[0]["ok"]! && S(m[0], "error")!.Contains("already sealed"));
        Expect("415 a file whose seal does not check out is not given a fresh one", !(bool)m[1]["ok"]! && S(m[1], "error")!.Contains("does not check out"));
        Expect("416 a missing file and a folder are said, and the good file after them is still sealed", code6 == 1 && !(bool)m[2]["ok"]! && !(bool)m[3]["ok"]! && (bool)m[4]["ok"]! && m.Count == 5, mixed[^2].ToJsonString());
        Expect("417 an empty 'made for' uses the department's own, and a bad one is refused", (bool)Answers(Ask(home, "seal", F("note.txt"), "--made-for", " ").Lines)[0]["ok"]! && !(bool)Answers(Ask(home, "seal", F("note.txt"), "--made-for", "Team\u202Eevil").Lines)[0]["ok"]!);
        File.WriteAllText(F("--trust"), "a file with a strange name");
        Expect("418 a file named like an option is a file", (string?)Answers(Ask(home, "seal", "--", F("--trust")).Lines)[0]["outName"] == "--trust.sealed.zip");

        // ================================================================ a trust list that ran out
        var practice = Desk.Find(new Home(home))!;
        var later = Desk.State(new Home(home), now.AddYears(11));
        Expect("419 when the company's list ran out the window says so before anyone checks a file", S(later, "note") is { } n && n.Contains("no file can be confirmed"), later.ToJsonString());
        Expect("420 and a genuine file then reads Do not open, never Verified", Desk.Shown(Checker.Check(made, Desk.Trust(practice, now.AddYears(11)), now.AddYears(11)), null) is var late && !(bool)late["ok"]! && S(late, "label") == "Do not open");

        // ================================================================ ending the practice
        File.WriteAllText(Path.Combine(home, "mine.txt"), "not part of the practice");
        var (_, ended) = Ask(home, "stop-practice");
        Expect("421 ending the practice removes its folder and nothing else", S(ended[0], "mode") == "new" && !Directory.Exists(Path.Combine(home, "practice")) && File.Exists(Path.Combine(home, "mine.txt")) && File.Exists(made));
        Directory.CreateDirectory(Path.Combine(home, "practice")); File.WriteAllText(Path.Combine(home, "practice", "thesis.txt"), "somebody's own folder");
        Ask(home, "stop-practice");
        Expect("422 a folder of that name that this program did not make is left alone", File.Exists(Path.Combine(home, "practice", "thesis.txt")));
        Directory.Delete(Path.Combine(home, "practice"), true);

        // ================================================================ joining a real company with the line IT sends
        var it = F("it"); var share = F("company share"); Directory.CreateDirectory(share);
        cli(["authority", "init", "--company", "Example Property Group", "--department", "IT Department", "--home", it]);
        var printed = cli(["authority", "share-setup", "--share", share, "--home", it]).Out.Split('\n').First(l => l.Contains("sonsetseal setup")).Trim();
        var quiet = $" --key-file --no-autostart --no-start --no-downloads --notify off --box-folder \"{F("my boxes")}\"";
        var plan = Ask(home, "read-line", "--line", printed).Lines[0];
        Expect("423 the line IT's program prints is understood as it is", S(plan, "share") == share && S(plan, "department") == "" && (bool)plan["reachable"]! && S(plan, "authority")!.Length > 10, plan.ToJsonString());
        var bent = printed.Replace("--", "\u2014").Replace("\"", "\u201C");
        Expect("424 so is the same line after a mail program changed its dashes and quotes", Ask(home, "read-line", "--line", bent).Lines[0].ToJsonString() == plan.ToJsonString(), bent);
        Expect("425 a line cut off in the middle is refused", Ask(home, "read-line", "--line", printed[..(printed.IndexOf("company share", StringComparison.Ordinal) + 4)]).Code == 2);
        Expect("426 anything else that is pasted is refused", Ask(home, "read-line", "--line", "rm everything").Code == 2 && Ask(home, "read-line", "--line", "").Code == 2);
        var noPin = printed[..printed.IndexOf("--pin-root", StringComparison.Ordinal)];
        Expect("427 a line with no fingerprint is refused, because anyone could pose as the company", Ask(home, "read-line", "--line", noPin) is { Code: 2 } r1 && S(r1.Lines[0], "error")!.Contains("fingerprint"));
        Expect("428 trusting whoever is there first is not offered in a window", Ask(home, "join", "--line", noPin + "--trust-on-first-use" + quiet, "--department", "Marketing Department").Code == 2 && S(Ask(home, "state").Lines[0], "mode") == "new");
        Expect("429 the placeholder is not taken for a department's name", Ask(home, "join", "--line", printed + quiet).Code == 2);
        Ask(home, "practice");
        var (code7, joined) = Ask(home, "join", "--line", printed + quiet, "--department", "Marketing Department");
        Expect("430 after joining the window waits and shows the key to read out", code7 == 0 && S(joined[0], "mode") == "waiting" && S(joined[0], "key")!.Length > 10 && !(bool)joined[0]["canSeal"]!, joined[0].ToJsonString());
        Expect("431 a real company always wins over the practice one", !(bool)joined[0]["practice"]! && S(joined[0], "company") == "Example Property Group");
        Expect("432 nothing can be sealed before the approval", Ask(home, "seal", F("note.txt")) is { Code: 2 } r2 && S(r2.Lines[0], "error")!.Contains("waiting"));
        cli(["authority", "approve", "--name", "Marketing Department", "--key", S(joined[0], "key")!, "--home", it]);
        var ready = Ask(home, "state").Lines[0];
        Expect("433 once IT approves, the window is ready by itself", S(ready, "mode") == "ready" && (bool)ready["canSeal"]! && (bool)ready["canCheck"]! && S(ready, "department") == "Marketing Department", ready.ToJsonString());
        Expect("434 practice is refused on a computer that is set up", Ask(home, "practice").Code == 2);
        var real = S(Ask(home, "seal", F("note.txt"), "--made-for", "Leasing team").Lines[0], "out")!;
        Expect("435 a real seal verifies, and a practice seal does not on a real computer", Ask(home, "check", real).Code == 0 && Answers(Ask(home, "check", made).Lines)[0] is var p && !(bool)p["ok"]! && S(p, "label") == "Do not open");
        var typed = cli(["check", real, "--home", home]);
        Expect("436 a plain 'check FILE' on that computer trusts what its own Check box trusts", typed.Code == 0 && typed.Out.Contains("VERIFIED") && cli(["check", made, "--home", home]).Code == 1);
        cli(["authority", "revoke", "--name", "Marketing Department", "--reason", "laptop lost", "--home", it]);
        Expect("437 a withdrawal reaches the very next check", Answers(Ask(home, "check", real).Lines)[0] is var gone && S(gone, "status") == "REVOKED" && S(gone, "label") == "Do not open", gone.ToJsonString());
        var folder = F("inside"); Directory.CreateDirectory(folder); File.Copy(F("note.txt"), Path.Combine(folder, "a.txt")); File.Copy(F("note.txt"), Path.Combine(folder, "b.txt"));
        Expect("438 a whole folder can be checked, and an empty one confirms nothing", Answers(Ask(home, "check", folder).Lines).Count == 2 && Directory.CreateDirectory(F("empty")).Exists && Ask(home, "check", F("empty")).Code == 2);
        File.WriteAllText(Path.Combine(F("my boxes"), "Check box", "settings.json"), "{ broken");
        Expect("439 with damaged settings nothing is confirmed", Ask(home, "check", real).Code == 2 && !(bool)Ask(home, "state").Lines[0]["canCheck"]!);
        Expect("439b an app opened from Downloads cannot set up a company, one in Applications can", !Desk.StaysPut("/Users/a/Downloads/File Seal.app/Contents/Helpers/sonsetseal", "/Users/a") && !Desk.StaysPut("/private/var/folders/x/AppTranslocation/1/d/File Seal.app/Contents/Helpers/sonsetseal", "/Users/a")
            && !Desk.StaysPut("/Users/a/Applications copy/File Seal.app/Contents/Helpers/sonsetseal", "/Users/a") && Desk.StaysPut("/Applications/File Seal.app/Contents/Helpers/sonsetseal", "/Users/a") && Desk.StaysPut("/Users/a/Applications/File Seal.app/Contents/Helpers/sonsetseal", "/Users/a") && Desk.StaysPut("/usr/local/bin/sonsetseal", "/Users/a"));
        Expect("440 no words the window shows carry a dash or a hyphen, or name a command", Said.Count > 40 && Said.All(w => !w.Contains('-') && !w.Contains('\u2013') && !w.Contains('\u2014')), Said.FirstOrDefault(w => w.Contains('-') || w.Contains('\u2013') || w.Contains('\u2014')) ?? "" + Said.Count);
    }
}
