using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SonsetSeal;

/// <summary>Nothing in a company may stop working because time passed: the list that renews itself, and the yearly certificate. The clock is pretend, moved through "now".</summary>
static class RenewalTests
{
    public static readonly List<string> Said = [];

    public static void Run(Action<string, bool, string> expect, string tempRoot, DateTimeOffset now, bool withStore, Func<string[], (int Code, string Out, string Err)> cli, bool list, bool certificate)
    {
        void Expect(string name, bool ok, string detail = "") => expect(name, ok, detail);
        string Try(Action a) { try { a(); return ""; } catch (SealException e) { Said.Add(e.Message); return e.Message; } }
        var top = Path.GetFullPath(Path.Combine(tempRoot, "renewal")); Directory.CreateDirectory(top);
        var zero = TimeSpan.Zero; Boxes.RenewalEvery = zero;
        void Aged(string f) => File.SetLastWriteTimeUtc(f, DateTime.UtcNow.AddHours(-1));

        // A company with a share, whose IT and departments are folders of this test.
        (Home It, string Share, string Pin) Company(string name, DateTimeOffset at, int listDays = 30)
        {
            var it = new Home(Path.Combine(top, name, "it")); var share = Path.Combine(top, name, "share"); Directory.CreateDirectory(share);
            Authority.Init(it, "Example Property Group", "IT Department", 10, listDays, at);
            return (it, share, Regex.Match(Authority.ShareSetup(it, share), "[0-9A-F]{64}").Value);
        }
        Home Join((Home It, string Share, string Pin) c, string company, string department, DateTimeOffset at, bool store = false, int days = 365)
        {
            var home = new Home(Path.Combine(top, company, Names.Slug(department)));
            SetupFlow.Run(home, new SetupFlow.Options { Share = c.Share, Department = department, MadeFor = "Leasing team", BoxFolder = Path.Combine(home.Root, "boxes"), KeyFile = !store, NoAutostart = true, NoDownloads = true, PinRoots = [c.Pin] }, at);
            Authority.Approve(c.It, department, Department.RequestKeyFingerprint(home, department), days, at);
            Boxes.RunSealBoxOnce(home, SealBox(home), at, zero);
            return home;
        }
        static string SealBox(Home h) => Path.Combine(h.Root, "boxes", "Seal box");
        static string CheckBox(Home h) => Path.Combine(h.Root, "boxes", "Check box");
        Boxes.BoxReport Pass(Home h, DateTimeOffset at) { var r = Boxes.RunSealBoxOnce(h, SealBox(h), at, zero); foreach (var n in r.Notes ?? []) Said.Add(n.Text); Said.Add(File.ReadAllText(Path.Combine(SealBox(h), "status.txt"))); return r; }
        Boxes.BoxReport Help(Home h, DateTimeOffset at) { var r = Boxes.RunAuthorityHelperOnce(h, at); foreach (var n in r.Notes ?? []) Said.Add(n.Text); return r; }
        string Drop(Home h, string name) { var f = Path.Combine(SealBox(h), "Drop here", name); File.WriteAllText(f, "%PDF " + name); Aged(f); return f; }
        string SealedCopy(Home h, string name) => Path.Combine(SealBox(h), "Sealed", Path.GetFileNameWithoutExtension(name) + ".sealed" + Path.GetExtension(name));
        string Status(Home h) => File.ReadAllText(Path.Combine(SealBox(h), "status.txt"));
        string HelperStatus(Home it) => File.ReadAllText(Path.Combine(Boxes.AuthorityHelperFolder(it), "status.txt"));
        string Verdict(string file, string trust, DateTimeOffset at) => Checker.Check(file, TrustPolicy.FromFolder(trust, at), at).Status;
        string SealAt(Home h, string department, string name, DateTimeOffset at)
        {
            var src = Path.Combine(h.Root, name); File.WriteAllText(src, "%PDF " + name);
            return Sealer.Seal(src, Department.Load(h, department), new Dictionary<string, string> { ["Made by"] = "J. Smith", ["Made for"] = "Leasing team", ["What it is"] = "Lease" }, src + ".sealed.pdf", sealedAt: at);
        }
        static string ListOf(string folder) => File.ReadAllText(Path.Combine(folder, "revoked.json"));

        // =================================================================================== the list never runs out by itself
        if (list)
        {
        {
            var t0 = now.AddDays(-60); var c = Company("list", t0); var h = Join(c, "list", "Marketing", t0);
            var file = SealAt(h, "Marketing", "a.pdf", t0.AddHours(1));
            Expect("500 without the helper every check stops when the list is a month old", Verdict(file, Path.Combine(c.Share, "Trust"), t0.AddDays(31)) == "CANNOT_CONFIRM");
            var first = RevocationList.NumberOf(ListOf(Path.Combine(c.Share, "Trust")))!.Value;
            Help(c.It, t0.AddHours(6));
            Expect("501 a list that is a few hours old is left alone", RevocationList.NumberOf(ListOf(c.It.Trust)) == first);
            for (var day = 6; day <= 60; day += 6) Help(c.It, t0.AddDays(day));
            Expect("502 with the helper the same file is still verified after 60 days, through the share", Verdict(file, Path.Combine(c.Share, "Trust"), now) == "VERIFIED" && RevocationList.NumberOf(ListOf(Path.Combine(c.Share, "Trust"))) == first + 10);
            Expect("503 the helper's status says until when the list is good and that the share has it", HelperStatus(c.It).Contains(Time.Day(now.AddDays(30))) && HelperStatus(c.It).Contains("has the newest one"), HelperStatus(c.It));
            // the authority's own answer, once the helper is set up but does not run
            Directory.CreateDirectory(Boxes.AuthorityHelperFolder(c.It)); Boxes.InstallAutostart(Boxes.AuthorityGroup, Boxes.AuthorityHelperFolder(c.It), c.It.Root, startNow: false);
            string fine = Authority.List(c.It, now.AddHours(20)).Last(), stale = Authority.List(c.It, now.AddDays(5)).Last(), over = Authority.List(c.It, now.AddDays(31)).Last(); Said.AddRange([fine, over]);
            Expect("503b a helper that is set up but does not run is found out by the age of the list", fine.Contains("renews it every day") && stale.Contains("was last renewed on " + Time.Day(now)) && over.Contains("RAN OUT") && !over.Contains("every day"), stale + " | " + over);
            Boxes.RemoveAutostart(Boxes.AuthorityGroup, Boxes.AuthorityHelperFolder(c.It));
            // two weeks off, then on again
            Help(c.It, now.AddDays(14));
            Expect("504 after two weeks switched off one look puts it right", Verdict(file, Path.Combine(c.Share, "Trust"), now.AddDays(40)) == "VERIFIED");
        }
        {
            var c = Company("length", now, listDays: 90); var h = Join(c, "length", "Marketing", now);
            Help(c.It, now.AddDays(2));
            Expect("505 a list that renews itself keeps the length IT chose", Authority.ListDays(c.It) == 90 && RevocationList.Dates(ListOf(c.It.Trust)).Until == now.AddDays(92));
            cli(["authority", "publish", "--home", c.It.Root]);
            Expect("506 publish by hand keeps it too, and --list-days changes it", Authority.ListDays(c.It) == 90 && cli(["authority", "publish", "--list-days", "45", "--home", c.It.Root]).Code == 0 && Authority.ListDays(c.It) == 45);
            cli(["authority", "revoke", "--name", "Marketing", "--reason", "laptop lost", "--home", c.It.Root]);
            Expect("507 so does withdrawing somebody", Authority.ListDays(c.It) == 45);
            for (var day = 3; day < 6; day++) Help(c.It, now.AddDays(day));
            Expect("508 whoever was withdrawn stays withdrawn through every renewal", RevocationList.Entries(ListOf(Path.Combine(c.Share, "Trust"))).Single().Name == "Marketing");
            var shortOne = Company("short", now, listDays: 1);
            Help(shortOne.It, now.AddHours(7));
            Expect("509 a list that lasts one day is renewed within the day", RevocationList.NumberOf(ListOf(shortOne.It.Trust)) == 2);
        }

        // ----- the share is away, then back
        {
            var c = Company("away", now); var away = c.Share + " (away)"; Directory.Move(c.Share, away); File.WriteAllText(c.Share, "a file where the share was");
            var one = Help(c.It, now.AddDays(1.1)); var two = Help(c.It, now.AddDays(2)); var late = Help(c.It, now.AddDays(3.5)); var again = Help(c.It, now.AddDays(3.6)); var next = Help(c.It, now.AddDays(4.6));
            Expect("510 a share that is away for a day is no reason for a message, after two days there is one a day", one.Notes!.Count + two.Notes!.Count == 0 && late.Notes!.Count == 1 && again.Notes!.Count == 0 && next.Notes!.Count == 1,
                $"{one.Notes!.Count} {two.Notes!.Count} {late.Notes!.Count} {again.Notes!.Count} {next.Notes!.Count}");
            Expect("511 the list here was renewed all the same, and the status says the share does not have it", RevocationList.NumberOf(ListOf(c.It.Trust)) == 4 && HelperStatus(c.It).Contains("does NOT have the newest"), HelperStatus(c.It));
            var once = cli(["authority", "run", "--once", "--home", c.It.Root]);
            File.Delete(c.Share); Directory.Move(away, c.Share);
            var before = RevocationList.NumberOf(ListOf(c.It.Trust)); Help(c.It, now.AddDays(4.6));
            Expect("512 when the share is back it gets the newest list at the next look, without a new one being signed", RevocationList.NumberOf(ListOf(Path.Combine(c.Share, "Trust"))) == before && RevocationList.NumberOf(ListOf(c.It.Trust)) == before);
            Expect("513 one look from the command line fails while the share is away and passes when it is back", once.Code == 1 && cli(["authority", "run", "--once", "--home", c.It.Root]).Code == 0, once.Out + once.Err);
            File.WriteAllText(Path.Combine(c.Share, "Trust", "revoked.json"), "somebody emptied this"); Help(c.It, now.AddDays(4.7));
            Expect("514 a list in the share that was damaged is put right at the next look", ListOf(Path.Combine(c.Share, "Trust")) == ListOf(c.It.Trust));
        }

        // ----- a clock that is wrong
        {
            var c = Company("clock", now); var good = ListOf(c.It.Trust);
            Help(c.It, now.AddDays(-400));
            Expect("515 a computer that wakes up with an old date does not sign a list with it", ListOf(c.It.Trust) == good && HelperStatus(c.It).Contains("Set the date right"), HelperStatus(c.It));
            Boxes.ClockPatience = zero; var told = Enumerable.Range(0, 4).SelectMany(_ => Help(c.It, now.AddDays(-400)).Notes!).ToList(); Boxes.ClockPatience = TimeSpan.FromMinutes(10);
            Expect("515b not even when the clock stays wrong: checks go on with the good list, and the person is told once", ListOf(c.It.Trust) == good && ListOf(Path.Combine(c.Share, "Trust")) == good && told.Single().Text.Contains("Set the date right") && !HelperStatus(c.It).Contains("signed again every day"), $"{told.Count} {HelperStatus(c.It)}");
            Expect("515c with the clock right again it renews as before", Help(c.It, now.AddDays(1)).Notes!.Count == 0 && RevocationList.Dates(ListOf(Path.Combine(c.Share, "Trust"))).From == now.AddDays(1) && !HelperStatus(c.It).Contains("NOT being renewed"));
            Help(c.It, now.AddDays(500)); var wrong = ListOf(c.It.Trust); Help(c.It, now.AddDays(2)); var left = ListOf(c.It.Trust); Authority.Publish(c.It, now.AddDays(2), 30, null);
            Expect("516 a list signed while the clock was ahead is left for a person, and publishing once puts it right", RevocationList.Dates(wrong).From > now.AddDays(400) && left == wrong && RevocationList.Dates(ListOf(Path.Combine(c.Share, "Trust"))).From == now.AddDays(2));
        }

        // ----- the authority exists twice, or came back from a backup
        {
            var c = Company("twice", now); foreach (var d in new[] { "Marketing", "Leasing" }) Join(c, "twice", d, now);
            var copy = new Home(Path.Combine(top, "twice", "it-copy")); CopyFolder(c.It.Root, copy.Root);
            Authority.Revoke(c.It, "Marketing", null, "laptop lost", 30, now.AddMinutes(1));
            Authority.Publish(copy, now.AddMinutes(2), 30, null);
            Expect("517 an authority put back from an old copy does not forget who was withdrawn since", RevocationList.Entries(ListOf(Path.Combine(c.Share, "Trust"))).Any(e => e.Name == "Marketing"));
            Authority.Revoke(copy, "Leasing", null, "laptop lost", 30, now.AddMinutes(3));
            int? N(Home h) => RevocationList.NumberOf(ListOf(h.Trust));
            for (var i = 0; i < 6; i++) { Help(c.It, now.AddMinutes(10 + i)); Help(copy, now.AddMinutes(10 + i)); }
            var settled = N(c.It);
            for (var i = 0; i < 6; i++) { Help(c.It, now.AddMinutes(20 + i)); Help(copy, now.AddMinutes(20 + i)); }
            Expect("518 two copies of one authority agree instead of outdoing each other, and both withdrawals hold", settled == N(c.It) && settled == N(copy) && RevocationList.Entries(ListOf(c.It.Trust)).Select(e => e.Name).Order().SequenceEqual(["Leasing", "Marketing"]), $"{settled} {N(c.It)} {N(copy)}");
            // both cut off from the share, each withdraws somebody else, so both lists carry the same number
            Join(c, "twice", "Accounts", now); Join(c, "twice", "Repairs", now); File.Copy(c.It.IssuedList, copy.IssuedList, true); var gone = c.Share + " (away)"; Directory.Move(c.Share, gone);
            Try(() => Authority.Revoke(c.It, "Accounts", null, "laptop lost", 30, now.AddMinutes(30))); Try(() => Authority.Revoke(copy, "Repairs", null, "laptop lost", 30, now.AddMinutes(31))); var same = N(c.It) == N(copy);
            Directory.Move(gone, c.Share); Help(c.It, now.AddMinutes(32)); Help(copy, now.AddMinutes(33)); Help(c.It, now.AddMinutes(34)); settled = N(copy);
            for (var i = 0; i < 4; i++) { Help(copy, now.AddMinutes(35 + i)); Help(c.It, now.AddMinutes(35 + i)); }
            Expect("518b two lists with the same number become one that holds both withdrawals", same && settled == N(copy) && ListOf(copy.Trust) == ListOf(c.It.Trust) && ListOf(copy.Trust) == ListOf(Path.Combine(c.Share, "Trust"))
                && RevocationList.Entries(ListOf(copy.Trust)).Select(e => e.Name).Order().SequenceEqual(["Accounts", "Leasing", "Marketing", "Repairs"]), $"{same} {settled} {N(c.It)} {N(copy)} {string.Join(",", RevocationList.Entries(ListOf(copy.Trust)).Select(e => e.Name))}");
            var stranger = Company("stranger", now); while (N(stranger.It) <= settled) Authority.Publish(stranger.It, now, 30, null);
            File.Copy(Path.Combine(stranger.It.Trust, "revoked.json"), Path.Combine(c.Share, "Trust", "revoked.json"), true); Help(c.It, now.AddMinutes(40));
            Expect("519 a list from somebody else's authority is not taken over, whatever its number", RevocationList.NumberOf(ListOf(Path.Combine(c.Share, "Trust"))) == settled);
        }

        // ----- withdrawing at the very moment the list is renewed: real separate programs, all at once
        {
            var c = Company("race", now); var names = Enumerable.Range(1, 6).Select(i => $"Department {"ABCDEF"[i - 1]}").ToList();
            foreach (var d in names) Join(c, "race", d, now);
            var self = (Environment.ProcessPath!, Path.GetFileNameWithoutExtension(Environment.ProcessPath) == "dotnet" ? new[] { typeof(RenewalTests).Assembly.Location } : []);
            Process Start(params string[] words)
            {
                var info = new ProcessStartInfo(self.Item1) { RedirectStandardOutput = true, RedirectStandardError = true };
                foreach (var w in self.Item2.Concat(["--as-program"]).Concat(words).Concat(["--home", c.It.Root])) info.ArgumentList.Add(w);
                return Process.Start(info)!;
            }
            var all = new List<Process>();
            foreach (var d in names) { all.Add(Start("authority", "revoke", "--name", d, "--reason", "laptop lost")); all.Add(Start("authority", "publish")); }
            var answers = all.Select(p => { var t = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd(); p.WaitForExit(); return (p.ExitCode, t); }).ToList();
            var held = RevocationList.Entries(ListOf(c.It.Trust)).Select(e => e.Name).Order().ToList();
            Expect("520 six withdrawals and six renewals at the same moment: none is lost, here and in the share", answers.All(a => a.ExitCode == 0) && held.SequenceEqual(names) && ListOf(c.It.Trust) == ListOf(Path.Combine(c.Share, "Trust"))
                && RevocationList.NumberOf(ListOf(c.It.Trust)) == 13, $"{string.Join(",", held)} {RevocationList.NumberOf(ListOf(c.It.Trust))} {answers.FirstOrDefault(a => a.ExitCode != 0).t}");
            var busy = Path.Combine(c.It.Authority, "authority.lock"); string refused;
            using (new FileStream(busy, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None)) { var was = Files.LockPatience; Files.LockPatience = TimeSpan.FromMilliseconds(200); refused = Try(() => Authority.Publish(c.It, now, 30, null)); Files.LockPatience = was; }
            Expect("521 a lock that does not come free gives a plain answer, and is free again afterwards", refused.Contains("right now") && Try(() => Authority.Publish(c.It, now, 30, null)) == "", refused);
        }

        // ----- starting at login, and taking a department off the same computer
        {
            var c = Company("login", now); var it = c.It;
            SetupFlow.Run(it, new SetupFlow.Options { Share = c.Share, Department = "Front Desk", MadeFor = "Leasing team", BoxFolder = Path.Combine(it.Root, "boxes"), KeyFile = true, NoStart = true, NoDownloads = true, PinRoots = [c.Pin] }, now);
            Expect("522 the authority says when nothing renews its list", cli(["authority", "list", "--home", it.Root]).Out.Contains("Nothing renews it by itself yet"));
            Directory.CreateDirectory(Boxes.AuthorityHelperFolder(it));
            Boxes.InstallAutostart(Boxes.AuthorityGroup, Boxes.AuthorityHelperFolder(it), it.Root, startNow: false);
            var item = Boxes.LoginItemTarget(Boxes.AuthorityGroup, Boxes.AuthorityHelperFolder(it)).Path;
            Expect("523 the helper has a login item of its own, and the authority says so", File.Exists(item) && Boxes.HasAuthorityHelper(it) && cli(["authority", "list", "--home", it.Root]).Out.Contains("renews it every day") && Boxes.FolderOfLoginItem(item) == Boxes.AuthorityHelperFolder(it));
            var words = Boxes.BoxArguments(Boxes.AuthorityGroup, Boxes.AuthorityHelperFolder(it), it.Root);
            Expect("524 the words in the login item are ones the program knows", cli([.. words, "--once"]).Code == 0 && Boxes.LoginItemFor(Boxes.AuthorityGroup, Boxes.AuthorityHelperFolder(it), it.Root, windows: true).Text.Contains("\"\"supervise\"\""));
            var off = SetupFlow.Uninstall(it, Path.Combine(it.Root, "boxes"), null);
            Expect("525 taking a department off IT's computer leaves the helper running, and says so", File.Exists(item) && Boxes.LoginItemsFor(it.Root).Count == 0 && off.Contains("Its helper was left running"), off);
            var gone = cli(["authority", "autostart", "--remove", "--home", it.Root]);
            Expect("526 the helper has its own way off the computer", !File.Exists(item) && gone.Out.Contains("Removed the login item for the authority helper"), gone.Out + gone.Err);
            Expect("527 the helper is refused where there is no authority", cli(["authority", "autostart", "--home", Path.Combine(top, "nothing here")]).Code == 2 && cli(["authority", "run", "--once", "--home", Path.Combine(top, "nothing here")]).Code == 2);
        }

        // =================================================================================== what a checking computer says and does
        {
            var t0 = now.AddDays(-25); var c = Company("warn", t0); var h = Join(c, "warn", "Marketing", t0);
            var watched = Path.Combine(top, "warn", "Watched"); Directory.CreateDirectory(watched);
            Boxes.SetupCheckBox(CheckBox(h), null, [], null, [watched]);
            Boxes.BoxReport Look(DateTimeOffset at) { var r = Boxes.RunCheckBoxOnce(h, CheckBox(h), at, zero); foreach (var n in r.Notes ?? []) Said.Add(n.Text); Said.Add(File.ReadAllText(Path.Combine(CheckBox(h), "status.txt"))); return r; }
            string Text(Boxes.BoxReport r) => string.Join(" / ", r.Notes!.Select(n => n.Text));
            File.Copy(SealAt(h, "Marketing", "a.pdf", t0.AddHours(1)), Path.Combine(watched, "a.sealed.pdf")); Aged(Path.Combine(watched, "a.sealed.pdf"));
            var early = Look(t0.AddDays(15)); var soon = Look(t0.AddDays(21)); var soonAgain = Look(t0.AddDays(24));
            Expect("530 a list in its last third is announced once, before it stops anything", !Text(early).Contains("runs out") && Text(soon).Contains("has not been renewed and runs out on " + Time.Day(t0.AddDays(30))) && soonAgain.Notes!.Count == 0, Text(early) + " | " + Text(soon));
            Expect("531 the status and the window say it too, and files are still checked", File.ReadAllText(Path.Combine(CheckBox(h), "status.txt")).Contains("runs out on") && ((string?)Desk.State(h, now)["note"])?.Contains("runs out on") == true && (bool)Desk.State(h, now)["canCheck"]!, Desk.State(h, now).ToJsonString());
            string Seen() => (string)JsonNode.Parse(File.ReadAllText(Path.Combine(CheckBox(h), "seen.json")))![Path.Combine(watched, "a.sealed.pdf")]!["gen"]!;
            var gen = Seen(); Help(c.It, t0.AddDays(25)); var quiet = Look(t0.AddDays(25));
            Expect("532 a fresh list with the same names gives no message, and nothing is read again because of it", quiet.Notes!.Count == 0 && quiet.Handled == 0 && Seen() == gen && ListOf(Path.Combine(CheckBox(h), "trust")) == ListOf(c.It.Trust), Text(quiet));
            var stopped = t0.AddDays(56); File.Copy(Path.Combine(watched, "a.sealed.pdf"), Path.Combine(watched, "b.sealed.pdf")); Aged(Path.Combine(watched, "b.sealed.pdf"));
            var dead = Look(stopped);
            Expect("533 when the list did run out, the file verified before is left in peace and the new one is not confirmed", Text(dead).Contains("Cannot confirm b.sealed.pdf") && !Text(dead).Contains("a.sealed.pdf") && Text(dead).Contains("ran out on"), Text(dead));
            Help(c.It, stopped); var back = Look(stopped);
            Expect("534 the renewed list makes the waiting file count again, by itself", Text(back) == "Verified b.sealed.pdf", Text(back));
            Authority.Revoke(c.It, "Marketing", null, "laptop lost", 30, stopped.AddMinutes(1)); var after = Look(stopped.AddMinutes(1));
            Expect("535 a withdrawal still reaches files that were verified before", after.Problems == 2, Text(after));
        }

        }
        // =================================================================================== the yearly certificate
        if (certificate)
        {
        foreach (var store in withStore ? new[] { false, true } : [false])
        {
            var how = store ? " (computer's own key store)" : ""; var tag = store ? "year-store" : "year";
            var t0 = now.AddDays(-340); var c = Company(tag, t0); var h = Join(c, tag, "Marketing", t0, store); Authority.Publish(c.It, now, 30, null);
            var old = SealAt(h, "Marketing", "old.pdf", t0.AddDays(3)); var firstEnd = Department.CertificateState(h, "Marketing", now)!.Until;
            Expect("540 a certificate in its middle years asks for nothing" + how, !Department.CertificateState(h, "Marketing", t0.AddDays(300))!.Due && Try(() => Department.Renew(h, "Marketing", t0.AddDays(300))).Contains("can be renewed from"));
            Drop(h, "during.pdf"); var ask = Pass(h, now); var state = Department.CertificateState(h, "Marketing", now)!;
            Expect("541 in the last month the box asks for a new one by itself, names the key, and goes on sealing" + how, ask.Handled == 1 && File.Exists(SealedCopy(h, "during.pdf")) && ask.Notes!.Any(n => n.Alert && n.Text.StartsWith("Tell the issuing department this key: " + state.Key)) && Status(h).Contains(state.Key!) && File.Exists(Path.Combine(c.Share, "Requests", "marketing.csr.pem")), string.Join(" / ", ask.Notes!.Select(n => n.Text)));
            Expect("542 it says so once, and the key stays the same" + how, Pass(h, now).Notes!.Count == 0 && Department.CertificateState(h, "Marketing", now)!.Key == state.Key);
            var help = Help(c.It, now); var help2 = Help(c.It, now);
            Expect("543 IT's helper says who asked, once" + how, help.Notes!.Count == 1 && help.Notes[0].Text.StartsWith("Marketing asks for its new certificate") && help2.Notes!.Count == 0 && HelperStatus(c.It).Contains("Marketing: the certificate runs out on"));
            Expect("544 the inbox calls it a renewal, with the key" + how, Authority.Inbox(c.It).Single() is { } line && line.StartsWith("RENEWAL") && line.Contains(state.Key!));
            Expect("545 IT cannot approve it with another key than the one it was told" + how, Try(() => Authority.Approve(c.It, "Marketing", "AAAA BBBB CCCC DDDD", 365, now)).Contains("does not match"));
            var approved = Authority.Approve(c.It, "Marketing", state.Key!, 365, now); var got = Pass(h, now); var renewed = Department.CertificateState(h, "Marketing", now)!;
            Expect("546 one approval and the new certificate is in use at the next look" + how, approved.Contains("files it sealed before stay good") && got.Notes!.Any(n => !n.Alert && n.Text.Contains("has its new certificate")) && renewed.Until > firstEnd.AddDays(300) && !renewed.Due && renewed.Key == null, approved);
            Drop(h, "after.pdf"); Pass(h, now); var later = now.AddDays(60); Authority.KeepListFresh(c.It, later);
            Expect("547 two months on, files sealed before, during and after the renewal all check out" + how, new[] { old, SealedCopy(h, "during.pdf"), SealedCopy(h, "after.pdf") }.All(f => Verdict(f, Path.Combine(c.Share, "Trust"), later) == "VERIFIED"),
                string.Join(" ", new[] { old, SealedCopy(h, "during.pdf"), SealedCopy(h, "after.pdf") }.Select(f => Verdict(f, Path.Combine(c.Share, "Trust"), later))));
            var dir = Path.Combine(h.Departments, "marketing"); var id = (JsonObject)JsonNode.Parse(File.ReadAllText(Path.Combine(dir, "identity.json")))!;
            Expect("548 the old key and certificate are gone from the computer" + how, id["finished"] == null && Directory.GetFiles(dir, "key*.pem").Length == (store ? 0 : 1) && Directory.GetFiles(dir, "cert*.pem").Length == 1 && !File.Exists(Path.Combine(dir, "renewal.json")), string.Join(" ", Directory.GetFiles(dir).Select(Path.GetFileName)));
            Expect("549 IT's list shows the old one as renewed, and a second request is too early" + how, Authority.List(c.It, now).Count(l => l.StartsWith("RENEWED")) == 1 && Authority.List(c.It, now).Count(l => l.StartsWith("ACTIVE")) == 1);
            Expect("550 the request that was answered is not left in the share" + how, !Authority.Inbox(c.It).Any(l => l.StartsWith("RENEWAL") || l.StartsWith("WAITING")));
            Authority.Revoke(c.It, "Marketing", null, "laptop lost", 30, now);
            Expect("551 withdrawing the department withdraws the old and the new certificate" + how, new[] { old, SealedCopy(h, "after.pdf") }.All(f => Verdict(f, c.It.Trust, now) == "REVOKED") && RevocationList.Entries(ListOf(c.It.Trust)).Count == 2);
            if (store)
            {
                // taken off in the middle of a renewal: no key may stay in the Keychain
                var c2 = Company("store-off", t0); var h2 = Join(c2, "store-off", "Leasing", t0, true); Authority.Publish(c2.It, now, 30, null); Pass(h2, now);
                string Thumb(string f) => (string)JsonNode.Parse(File.ReadAllText(Path.Combine(h2.Departments, "leasing", f)))!["key_thumbprint"]!;
                string used = Thumb("identity.json"), next = Thumb("renewal.json"); var both = OsKeyStore.Find(used) != null && OsKeyStore.Find(next) != null && used != next;
                Department.Remove(h2, "Leasing"); Department.Remove(h, "Marketing");
                Expect("552 a department taken off in the middle of a renewal leaves no key behind (computer's own key store)", both && OsKeyStore.Find(used) == null && OsKeyStore.Find(next) == null && OsKeyStore.Find((string)id["key_thumbprint"]!) == null);
            }
        }

        // ----- nobody approved in time
        {
            var t0 = now.AddDays(-366); var c = Company("ended", t0); var h = Join(c, "ended", "Marketing", t0); Authority.Publish(c.It, now, 30, null);
            var old = SealAt(h, "Marketing", "old.pdf", t0.AddDays(300)); var file = Drop(h, "Lease.pdf"); var r = Pass(h, now); var key = Department.CertificateState(h, "Marketing", now)!.Key!;
            Expect("553 after the last day files wait in Drop here instead of going to Problems, and the reason and the key are there", r.Problems == 0 && r.Waiting == 1 && File.Exists(file) && Status(h).Contains("ran out on") && Status(h).Contains(key) && r.Notes!.Single().Text.Contains(key), Status(h));
            Expect("554 the window says the same", ((string?)Desk.State(h, now)["sealNote"])is { } note && note.EndsWith("\n" + key) && note.Contains("ran out on"), Desk.State(h, now).ToJsonString());
            Expect("555 sealing by hand gives the day it ran out", Try(() => Sealer.Seal(Path.Combine(h.Root, "old.pdf"), Department.Load(h, "Marketing"), new Dictionary<string, string> { ["Made by"] = "J", ["Made for"] = "L", ["What it is"] = "x" }, Path.Combine(h.Root, "x.pdf"))).Contains("ran out on"));
            Authority.Approve(c.It, "Marketing", key, 365, now); r = Pass(h, now);
            Expect("556 once approved, the file that waited is sealed by itself, and old files are still good", r.Handled == 1 && !File.Exists(file) && Verdict(SealedCopy(h, "Lease.pdf"), c.It.Trust, now) == "VERIFIED" && Verdict(old, c.It.Trust, now) == "VERIFIED");
        }

        // ----- the key a person has to read out is always whole on the screen
        {
            var t0 = now.AddDays(-340); var c = Company("loud", t0); var name = "Residential Leasing and Tenant Relations of the Eastern Province"; var h = Join(c, "loud", name, t0); Authority.Publish(c.It, now, 30, null);
            for (var i = 0; i < 4; i++) Drop(h, $"Lease {i}.pdf");
            var r = Pass(h, now); var key = Department.CertificateState(h, name, now)!.Key!; var shown = new List<string>(); Notify.Sink = (_, m) => shown.Add(m);
            try { Boxes.Announce(r, "problems", Notify.Send); Boxes.Announce(r, "all", Notify.Send); } finally { Notify.Sink = null; }
            Expect("556b the key is whole in its own message, with a long department name and four files sealed in the same moment", r.Handled == 4 && shown.Count == 3 && shown[0].Contains(key) && shown[1].Contains(key) && !shown[2].Contains(key), string.Join(" / ", shown));
        }

        // ----- a renewal that goes wrong never costs a day of sealing
        {
            var t0 = now.AddDays(-340); var c = Company("stuck", t0); var h = Join(c, "stuck", "Marketing", t0); Authority.Publish(c.It, now, 30, null); var dir = Path.Combine(h.Departments, "marketing");
            var was = Files.LockPatience; Files.LockPatience = TimeSpan.FromMilliseconds(100); var handled = 0; var alerts = new List<string>(); string said;
            using (new FileStream(Path.Combine(dir, "department.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
            {
                for (var i = 0; i < 3; i++) { Drop(h, $"a{i}.pdf"); var r = Pass(h, now); handled += r.Handled; alerts.AddRange(r.Notes!.Where(n => n.Alert).Select(n => n.Text)); }
                said = Status(h);
            }
            Files.LockPatience = was;
            Expect("556c when the new key cannot be made, every file is still sealed with the old one, and that is said once", handled == 3 && alerts.Single().Contains("could not be renewed yet") && said.StartsWith("Working") && said.Contains("new key could not be made yet"), $"{handled} {string.Join(" / ", alerts)} {said}");
            var next = Pass(h, now); var key = Department.CertificateState(h, "Marketing", now)!.Key;
            Expect("556d the next look makes the key by itself", key != null && next.Notes!.Any(n => n.Text.Contains(key)));
            // the certificate is in, but the old key will not go away
            Authority.Approve(c.It, "Marketing", key!, 365, now); Pass(h, now); Files.LockPatience = TimeSpan.FromMilliseconds(100);
            using (new FileStream(Path.Combine(dir, "department.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None)) { Drop(h, "b.pdf"); handled = Pass(h, now).Handled; }
            Files.LockPatience = was; Pass(h, now);
            Expect("556e an old key that cannot be removed yet stops nothing, and goes at a later look", handled == 1 && Directory.GetFiles(dir, "key*.pem").Length == 1);
            Expect("556f the window seals after a renewal too", (bool)Desk.State(h, now)["canSeal"]! && Desk.State(h, now)["sealNote"] == null && !((string)Desk.State(h, now)["mode"]!).Contains("new"), Desk.State(h, now).ToJsonString());
            using (new FileStream(Path.Combine(dir, "department.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None)) { Files.LockPatience = TimeSpan.FromMilliseconds(100); Drop(h, "late.pdf"); var end = Boxes.RunSealBoxOnce(h, SealBox(h), now.AddDays(366), zero); said = Status(h); Files.LockPatience = was; handled = end.Waiting; }
            Expect("556g past the last day without a new key the status says so instead of Working", handled == 1 && said.StartsWith("The certificate of Marketing ran out") && said.Contains("could not be made yet"), said);
        }

        // ----- the messages are few
        {
            var t0 = now.AddDays(-330); var c = Company("few", t0); var h = Join(c, "few", "Marketing", t0); var count = 0; var alerts = new List<string>();
            for (var day = 331; day <= 370; day++) for (var look = 0; look < 3; look++) { count++; alerts.AddRange(Pass(h, t0.AddDays(day)).Notes!.Where(n => n.Alert).Select(n => n.Text)); }
            Expect("557 forty days without an answer from IT give three messages in all", alerts.Count == 3 && alerts[2].Contains("cannot seal"), $"{alerts.Count} of {count}: {string.Join(" / ", alerts)}");
        }

        // ----- somebody else writes into the share
        {
            var t0 = now.AddDays(-340); var c = Company("swap", t0); var h = Join(c, "swap", "Marketing", t0); Authority.Publish(c.It, now, 30, null); Pass(h, now);
            var key = Department.CertificateState(h, "Marketing", now)!.Key!; var request = Path.Combine(c.Share, "Requests", "marketing.csr.pem");
            using var theirs = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var csr = new System.Security.Cryptography.X509Certificates.CertificateRequest(Names.Build("Marketing", null), theirs, HashAlgorithmName.SHA256).CreateSigningRequest();
            File.WriteAllBytes(request, csr);
            Expect("558 a request swapped in the share is refused, because the key is not the one the department read out", Try(() => Authority.Approve(c.It, "Marketing", key, 365, now)).Contains("does not match"));
            File.Delete(request); Pass(h, now);
            Expect("559 a request that was deleted from the share is put back", File.Exists(request) && Authority.Inbox(c.It).Single().Contains(key));
            // the right key, certified by somebody else's authority, with that authority put into the share
            var stranger = Company("swap-stranger", now); var signed = Authority.SignRequest(stranger.It, File.ReadAllBytes(request), "Marketing", 365, now);
            var realCa = File.ReadAllBytes(Path.Combine(c.Share, "Trust", "ca.pem")); File.Copy(stranger.It.CaPem, Path.Combine(c.Share, "Trust", "ca.pem"), true); File.Copy(signed, Path.Combine(c.Share, "Certificates", "marketing.pem"), true);
            var fooled = Pass(h, now); var stays = Department.CertificateState(h, "Marketing", now)!; Drop(h, "still.pdf"); var still = Pass(h, now);
            Expect("560 a certificate from another authority is not installed, is reported, and the box goes on with the one it has", stays.Key == key && fooled.Notes!.Any(n => n.Alert && n.Text.Contains("not the one pinned")) && still.Handled == 1);
            File.WriteAllBytes(Path.Combine(c.Share, "Trust", "ca.pem"), realCa); Pass(h, now);
            Expect("561 the same certificate beside the real authority is refused too", Department.CertificateState(h, "Marketing", now)!.Key == key);
            Expect("562 IT's own tool still refuses a second certificate for a department outside its last month", Try(() => { var d = Join(c, "swap", "Leasing", now); Authority.SignRequest(c.It, new System.Security.Cryptography.X509Certificates.CertificateRequest(Names.Build("Leasing", null), theirs, HashAlgorithmName.SHA256).CreateSigningRequest(), "Leasing", 365, now); }).Contains("already has a working certificate"));
            Authority.Approve(c.It, "Marketing", key, 365, now); Pass(h, now);
            Expect("563 the real approval still goes through after all that", Department.CertificateState(h, "Marketing", now)!.Until > now.AddDays(300));
        }

        // ----- the share is away when the new key is made, and the program is stopped at the worst moment
        {
            var t0 = now.AddDays(-340); var c = Company("cut", t0); var h = Join(c, "cut", "Marketing", t0); Authority.Publish(c.It, now, 30, null);
            var away = c.Share + " (away)"; Directory.Move(c.Share, away); Drop(h, "a.pdf"); var r = Pass(h, now); var key = Department.CertificateState(h, "Marketing", now)!;
            Expect("564 with the share away the box seals, and says the request still has to go out", r.Handled == 1 && key is { Sent: false, Key: not null } && Status(h).Contains("could not be put in the company share yet"), Status(h));
            var madeUp = Directory.Exists(c.Share);
            try { Authority.Publish(c.It, now, 30, null); } catch (SealException) { }
            Directory.CreateDirectory(c.Share); Help(c.It, now); var emptied = Directory.GetFileSystemEntries(c.Share).Length; Directory.Delete(c.Share);
            Expect("564b nothing is ever made in the place of a share that is not connected", !madeUp && emptied == 0 && HelperStatus(c.It).Contains("does NOT have"), $"{madeUp} {emptied}");
            Directory.Move(away, c.Share); Pass(h, now);
            Expect("565 when it is back the request goes out by itself", Authority.Inbox(c.It).Single().Contains(key.Key!) && Department.CertificateState(h, "Marketing", now)!.Sent);
            var dir = Path.Combine(h.Departments, "marketing"); string note = File.ReadAllText(Path.Combine(dir, "renewal.json")), csr = File.ReadAllText(Path.Combine(dir, "renewal.csr.pem"));
            Authority.Approve(c.It, "Marketing", key.Key!, 365, now); Pass(h, now);
            File.WriteAllText(Path.Combine(dir, "renewal.json"), note); File.WriteAllText(Path.Combine(dir, "renewal.csr.pem"), csr);   // as if it was stopped right after the switch
            Drop(h, "b.pdf"); var whole = Pass(h, now).Handled == 1 && Department.CertificateState(h, "Marketing", now)!.Key == null; var nextYear = Department.Renew(h, "Marketing", now.AddDays(340));
            Expect("566 stopped right after the switch, the department still seals, and next year it makes a new key and not that one again", whole && nextYear.Key != null && nextYear.Key != key.Key);
        }
        {
            var c = Company("behind", now); var h = Join(c, "behind", "Marketing", now); var f = Drop(h, "a.pdf"); var r = Pass(h, now.AddDays(-400));
            Expect("567 with a clock that is behind, files wait, no key is made, and the person is told to set the clock", r is { Waiting: 1, Problems: 0 } && File.Exists(f) && Department.CertificateState(h, "Marketing", now)!.Key == null && r.Notes!.Single().Text.Contains("clock"), Status(h));
            Expect("568 and it seals again when the clock is right", Pass(h, now).Handled == 1);
        }

        // ----- year after year, and a company without a share
        {
            var t0 = now.AddDays(-700); var c = Company("years", t0); var h = Join(c, "years", "Marketing", t0); var pins = new[] { c.Pin };
            var files = new List<string> { SealAt(h, "Marketing", "year1.pdf", t0.AddDays(100)) };
            foreach (var day in new[] { 345, 690 })
            {
                var at = t0.AddDays(day); Authority.KeepListFresh(c.It, at);
                var s = Department.KeepRenewed(h, "Marketing", c.Share, pins, at); Authority.Approve(c.It, "Marketing", s.Key!, 365, at);
                s = Department.KeepRenewed(h, "Marketing", c.Share, pins, at); files.Add(SealAt(h, "Marketing", $"day{day}.pdf", at.AddHours(1)));
            }
            Department.KeepRenewed(h, "Marketing", c.Share, pins, now); Authority.KeepListFresh(c.It, now);
            Expect("569 a file from every certificate is good after two renewals", files.Count == 3 && files.All(f => Verdict(f, Path.Combine(c.Share, "Trust"), now) == "VERIFIED") && Directory.GetFiles(Path.Combine(h.Departments, "marketing"), "*.pem").Length == 3, string.Join(" ", files.Select(f => Verdict(f, c.It.Trust, now))));
        }
        {
            var t0 = now.AddDays(-340); var it = new Home(Path.Combine(top, "hand", "it")); Authority.Init(it, "Example Property Group", "IT Department", 10, 30, t0);
            var h = new Home(Path.Combine(top, "hand", "dept")); Department.Request(h, "Marketing", true, t0);
            Department.Install(h, "Marketing", File.ReadAllBytes(Authority.SignRequest(it, File.ReadAllBytes(Path.Combine(h.Departments, "marketing", "request.csr.pem")), "Marketing", 365, t0)));
            var said = cli(["department", "renew", "--name", "Marketing", "--home", h.Root]); var path = Regex.Match(said.Out, @"secret: (.+)").Groups[1].Value.Trim(); var key = Department.CertificateState(h, "Marketing", now)!.Key!;
            var sign = cli(["authority", "sign", "--request", path, "--name", "Marketing", "--key", key, "--home", it.Root]); var cert = Regex.Match(sign.Out, @"secret: (.+)").Groups[1].Value.Trim();
            var put = cli(["department", "install", "--cert", cert, "--home", h.Root]);
            Expect("570 without a share it is one command, one file out and one file back", said.Code == 0 && said.Out.Contains(key) && sign.Code == 0 && put.Code == 0 && Department.CertificateState(h, "Marketing", now)!.Until > now.AddDays(300), said.Out + said.Err + sign.Err + put.Err);
            foreach (var day in new[] { 345, 690 })   // two more years by hand, with no Seal box to tidy up in between
            {
                var at = now.AddDays(day); var asked = Department.Renew(h, "Marketing", at);
                Department.Install(h, "Marketing", File.ReadAllBytes(Authority.SignRequest(it, File.ReadAllBytes(Department.RenewalRequest(h, "Marketing")), "Marketing", 365, at, asked.Key)), null, at);
            }
            Expect("570b renewing by hand year after year keeps at most the last old key", Directory.GetFiles(Path.Combine(h.Departments, "marketing"), "key*.pem").Length == 2 && Directory.GetFiles(Path.Combine(h.Departments, "marketing"), "cert*.pem").Length == 2, string.Join(" ", Directory.GetFiles(Path.Combine(h.Departments, "marketing")).Select(Path.GetFileName)));
            Expect("571 the list of departments shows how long each is good", cli(["department", "list", "--home", h.Root]).Out is { } l && l.StartsWith("READY") && l.Contains("certificate good until"));
            Expect("572 a certificate for a key this department never had is refused as before", Try(() => Department.Install(h, "Marketing", File.ReadAllBytes(it.CaPem))).Contains("not made for this department's key"));
        }
        }
        // Commands and paths may hold a hyphen, nothing else may.
        for (var i = 0; i < Said.Count; i++) Said[i] = Regex.Replace(Said[i], @"'(authority|department) [^']*'|sonsetseal [a-z]+ [a-z-]+( --[a-z]+)*", "");
        Expect($"573 nothing said here carries a dash ({(list ? "list" : "")}{(certificate ? "certificate" : "")})", Said.Count > 10 && !Said.Any(t => Regex.IsMatch(Regex.Replace(t, @"(/|[A-Z]:\\)[^\n]*", ""), @"[\u2013\u2014]|\w-\w| - ")), Said.FirstOrDefault(t => Regex.IsMatch(Regex.Replace(t, @"(/|[A-Z]:\\)[^\n]*", ""), @"[\u2013\u2014]|\w-\w| - ")) ?? $"{Said.Count} sentences");
        Boxes.RenewalEvery = TimeSpan.FromSeconds(30);
    }

    private static void CopyFolder(string from, string to)
    {
        foreach (var d in Directory.GetDirectories(from, "*", SearchOption.AllDirectories).Prepend(from)) Directory.CreateDirectory(Path.Combine(to, Path.GetRelativePath(from, d)));
        foreach (var f in Directory.GetFiles(from, "*", SearchOption.AllDirectories)) File.Copy(f, Path.Combine(to, Path.GetRelativePath(from, f)));
    }
}
