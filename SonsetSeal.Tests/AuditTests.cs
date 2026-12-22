using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SonsetSeal;

/// <summary>What the audit of 2026-12-22 found and what was done about it: names, skipped files, a copy of the authority, text files, and withdrawing from a day.</summary>
static class AuditTests
{
    public static readonly List<string> Said = [];

    public static void Run(Action<string, bool, string> expect, string tempRoot, DateTimeOffset now, Func<string[], (int Code, string Out, string Err)> cli)
    {
        void Expect(string name, bool ok, string detail = "") => expect(name, ok, detail);
        string Try(Action a) { try { a(); return ""; } catch (SealException e) { Said.Add(e.Message); return e.Message; } }
        var top = Path.GetFullPath(Path.Combine(tempRoot, "audit")); Directory.CreateDirectory(top);
        var zero = TimeSpan.Zero; var keep = Boxes.RenewalEvery; Boxes.RenewalEvery = zero;
        void Aged(string f, double hours = 1) => File.SetLastWriteTimeUtc(f, DateTime.UtcNow.AddHours(-hours));

        (Home It, string Share, string Pin) Company(string name, DateTimeOffset at)
        {
            var it = new Home(Path.Combine(top, name, "it")); var share = Path.Combine(top, name, "share"); Directory.CreateDirectory(share);
            Authority.Init(it, "Example Property Group", "IT Department", 10, 30, at);
            return (it, share, Regex.Match(Authority.ShareSetup(it, share), "[0-9A-F]{64}").Value);
        }
        Home Ask((Home It, string Share, string Pin) c, string company, string department, string folder, DateTimeOffset at)
        {
            var home = new Home(Path.Combine(top, company, folder));
            SetupFlow.Run(home, new SetupFlow.Options { Share = c.Share, Department = department, MadeFor = "Leasing team", BoxFolder = Path.Combine(home.Root, "boxes"), KeyFile = true, NoAutostart = true, NoDownloads = true, PinRoots = [c.Pin] }, at);
            return home;
        }
        Home Join((Home It, string Share, string Pin) c, string company, string department, string folder, DateTimeOffset at)
        {
            var home = Ask(c, company, department, folder, at);
            Authority.Approve(c.It, department, Department.RequestKeyFingerprint(home, department), 365, at);
            Boxes.RunSealBoxOnce(home, SealBox(home), at, zero);
            return home;
        }
        static string SealBox(Home h) => Path.Combine(h.Root, "boxes", "Seal box");
        static string CheckBox(Home h) => Path.Combine(h.Root, "boxes", "Check box");
        Boxes.BoxReport Pass(Home h, DateTimeOffset at) { var r = Boxes.RunSealBoxOnce(h, SealBox(h), at, zero); foreach (var n in r.Notes ?? []) Said.Add(n.Text); return r; }
        Boxes.BoxReport Look(Home h, DateTimeOffset at) { var r = Boxes.RunCheckBoxOnce(h, CheckBox(h), at, zero); foreach (var n in r.Notes ?? []) Said.Add(n.Text); return r; }
        string Drop(Home h, string name, string text = "%PDF example") { var f = Path.Combine(SealBox(h), "Drop here", name); File.WriteAllText(f, text); Aged(f); return f; }
        string Arrive(Home h, string name, string text = "%PDF example") { var f = Path.Combine(CheckBox(h), "Incoming", name); File.WriteAllText(f, text); Aged(f); return f; }
        string Verdict(string file, string trust, DateTimeOffset at) => Checker.Check(file, TrustPolicy.FromFolder(trust, at), at).Status;
        string[] In(Home h, string box, string sub) => Directory.GetFiles(Path.Combine(box == "seal" ? SealBox(h) : CheckBox(h), sub)).Select(f => Path.GetFileName(f)).Order(StringComparer.Ordinal).ToArray();

        // ============================================================================================================== names
        {
            Expect("600 a plain name keeps the file name it always had", Names.Slug("Marketing Department") == "marketing-department" && Names.Slug("HR 2") == "hr-2" && Names.OlderSlug("Marketing Department") == null);
            string[] hard = ["R&D", "R D", "R-D", "R/D", "r.d", "R+D", "R&D 2", "Équipe", "École", "التسويق", "ግብይት", "市场部", "Отдел продаж", "Μάρκετινγκ", "CON", "Con sole", "NUL"];
            var made = hard.Select(Names.Slug).ToList();
            Expect("601 seventeen names that used to clash or be refused have seventeen file names", made.Distinct().Count() == hard.Length, string.Join(" ", made));
            Expect("602 every one of them is safe as a file name on a Mac and on Windows", made.All(s => Regex.IsMatch(s, "^[a-z0-9_-]{1,90}\\z")) && Names.Slug("CON") != "con" && Names.Slug("NUL") != "nul", string.Join(" ", made));
            Expect("603 capitals make no difference, in any alphabet", Names.Slug("ОТДЕЛ ПРОДАЖ") == Names.Slug("Отдел продаж") && Names.Slug("r&d") == Names.Slug("R&D") && Names.Slug("ÉQUIPE") == Names.Slug("Équipe"));
            Expect("604 no plain name can be chosen to land on another name's file", !Names.Slug("R&D").Equals(Names.Slug(Names.Slug("R&D").Replace('_', ' ').Replace('-', ' '))));
            Expect("605 one word in two alphabets is refused, whole words in two alphabets are not", Try(() => Names.CleanStrict("M\u0430rketing", "department name")).Contains("two alphabets") && Try(() => Names.CleanStrict("\u0391ccounting", "department name")).Contains("two alphabets")
                && Names.CleanStrict("IT Отдел", "department name") == "IT Отдел" && Names.CleanStrict("Équipe Ventes", "department name") == "Équipe Ventes");

            var cases = File.ReadLines(Path.Combine(AppContext.BaseDirectory, "name-letters.txt")).Select(l => l.Split(' ').Select(x => Encoding.UTF8.GetString(Convert.FromHexString(x))).ToArray()).ToList();
            var wrong = cases.Count(x => NameLetters.Join(x[0]) != x[1] || NameLetters.Join(x[1]) != x[1]);
            Expect("605b letters and accents are joined exactly as the Unicode standard says, for every letter there is and thousands of random piles", cases.Count > 5000 && wrong == 0, $"{wrong} of {cases.Count}");

            var c = Company("names", now); var homes = new Dictionary<string, Home>(); var n = 0;
            foreach (var d in new[] { "R&D", "R D", "التسويق", "ግብይት", "市场部", "Отдел продаж" }) homes[d] = Ask(c, "names", d, "d" + n++, now);
            Expect("606 six such departments ask at once and all six requests wait", Authority.Inbox(c.It, now).Count(l => l.StartsWith("WAITING")) == 6, string.Join(" | ", Authority.Inbox(c.It, now)));
            foreach (var (d, h) in homes) { Authority.Approve(c.It, d, Department.RequestKeyFingerprint(h, d), 365, now); Drop(h, "Lease.pdf"); Pass(h, now); }
            var good = homes.Where(p => Verdict(Path.Combine(SealBox(p.Value), "Sealed", "Lease.sealed.pdf"), c.It.Trust, now) == "VERIFIED").Select(p => p.Key).ToList();
            Expect("607 each is approved, seals and is verified under its own name", good.Count == 6 && homes.All(p => Checker.Check(Path.Combine(SealBox(p.Value), "Sealed", "Lease.sealed.pdf"), TrustPolicy.FromFolder(c.It.Trust, now), now).Details?.Signer == p.Key), string.Join(" ", good));
            Authority.Revoke(c.It, "R&D", null, "laptop lost", 30, now.AddMinutes(1));
            Expect("608 withdrawing R&D leaves R D alone", Verdict(Path.Combine(SealBox(homes["R&D"]), "Sealed", "Lease.sealed.pdf"), c.It.Trust, now.AddMinutes(2)) == "REVOKED" && Verdict(Path.Combine(SealBox(homes["R D"]), "Sealed", "Lease.sealed.pdf"), c.It.Trust, now.AddMinutes(2)) == "VERIFIED");

            // Typed as one letter in the department, and as a letter with an accent after it by IT. Korean the way a Mac file name gives it.
            var accents = Ask(c, "names", "Équipe", "accents", now); var korean = Ask(c, "names", "\u1106\u1161\u110F\u1166\u1110\u1175\u11BC", "korean", now);
            Expect("608b a name with an accent is one name however it was typed", Try(() => Authority.Approve(c.It, "E\u0301quipe", Department.RequestKeyFingerprint(accents, "E\u0301quipe"), 365, now)) == "" && Try(() => Authority.Approve(c.It, "마케팅", Department.RequestKeyFingerprint(korean, "마케팅"), 365, now)) == ""
                && Department.TryInstallFromShare(accents, "Équipe", c.Share, [c.Pin], now).Installed && Try(() => Authority.Revoke(c.It, "e\u0301quipe", null, "gone", 30, now.AddMinutes(1))) == "");

            // What a program from before this change left behind: the folder, the request and the certificate under the older file name.
            var old = Ask(c, "names", "Ventes et Équipe", "older", now); string today = Names.Slug("Ventes et Équipe"), before = Names.OlderSlug("Ventes et Équipe")!;
            Directory.Move(Path.Combine(old.Departments, today), Path.Combine(old.Departments, before)); File.Move(Path.Combine(c.Share, "Requests", today + ".csr.pem"), Path.Combine(c.Share, "Requests", before + ".csr.pem"));
            var key = Department.RequestKeyFingerprint(old, "Ventes et Équipe");
            Authority.Approve(c.It, "Ventes et Équipe", key, 365, now);
            Expect("609 a request left by an older program is found and answered where that program looks", File.Exists(Path.Combine(c.Share, "Certificates", before + ".pem")) && File.Exists(Path.Combine(c.Share, "Certificates", today + ".pem")));
            File.Delete(Path.Combine(c.Share, "Certificates", today + ".pem")); Drop(old, "Lease.pdf"); Pass(old, now);
            Expect("610 a department set up by an older program goes on working after the update", In(old, "seal", "Sealed").Contains("Lease.sealed.pdf") && Directory.GetDirectories(old.Departments).Length == 1, string.Join(" ", In(old, "seal", "Sealed")));
            var soon = now.AddDays(350); Authority.Publish(c.It, soon, 30, null); Pass(old, soon); var asked = Department.CertificateState(old, "Ventes et Équipe", soon)!;
            Authority.Approve(c.It, "Ventes et Équipe", asked.Key!, 365, soon); Pass(old, soon);
            Expect("611 and is renewed a year later", Department.CertificateState(old, "Ventes et Équipe", soon.AddDays(60))!.CanSeal(soon.AddDays(60)));
            // An older name file that belongs to somebody else must not be taken.
            var late = Ask(c, "names", "Q&A", "late", now); File.Copy(Path.Combine(c.Share, "Certificates", Names.Slug("R D") + ".pem"), Path.Combine(c.Share, "Certificates", Names.OlderSlug("Q&A") + ".pem"));
            Expect("612 a certificate of somebody else under an older file name is not taken for this one", !Department.TryInstallFromShare(late, "Q&A", c.Share, [c.Pin], now).Installed && Department.TryInstallFromShare(late, "Q&A", c.Share, [c.Pin], now).Problem == null);
            Expect("613 a department can be named to remove it, whatever its alphabet", Try(() => Department.Remove(homes["ግብይት"], "ግብይት")) == "" && !Department.Exists(homes["ግብይት"], "ግብይት"));
        }

        // ================================================================================================ files that used to be skipped
        {
            var c = Company("skipped", now); var h = Join(c, "skipped", "Marketing", "dept", now);
            foreach (var name in new[] { "README.txt", "log.txt", "status.txt", ".hidden plan.pdf", "Notes.why.txt" }) Drop(h, name, name.EndsWith("pdf") ? "%PDF x" : "Words that somebody wrote.");
            Pass(h, now); var left = In(h, "seal", "Drop here");
            Expect("620 README.txt, log.txt, status.txt and a note of one's own are sealed like any file", In(h, "seal", "Done").Intersect(["README.txt", "log.txt", "status.txt", "Notes.why.txt"]).Count() == 4, string.Join(" ", left));
            foreach (var name in new[] { "~Budget.pdf", "Half.pdf.crdownload", "Draft.tmp" }) Drop(h, name);
            Said.Clear(); var first = Pass(h, now); var second = Pass(h, now);
            Expect("621 a name that looks unfinished is not sealed, and the person is told once", left.Contains(".hidden plan.pdf") && In(h, "seal", "Drop here").Length == 4 && first.Notes!.Count(x => x.Alert && x.Text.Contains("Give it another name")) == 3 && second.Notes!.Count == 0, string.Join(" | ", first.Notes!.Select(x => x.Text)));
            File.Move(Path.Combine(SealBox(h), "Drop here", "~Budget.pdf"), Path.Combine(SealBox(h), "Drop here", "Budget.pdf")); Pass(h, now);
            Expect("622 with another name it is sealed", In(h, "seal", "Sealed").Contains("Budget.sealed.pdf"));
            var fresh = Path.Combine(SealBox(h), "Drop here", "Coming.pdf.part"); File.WriteAllText(fresh, "%PDF"); var quiet = Pass(h, Time.Now());
            Expect("623 a download that is still running is left alone without a word", File.Exists(fresh) && quiet.Notes!.Count == 0);

            // System litter, as a Mac, Windows and Office really write it.
            void Litter(string folder)
            {
                File.WriteAllBytes(Path.Combine(folder, ".DS_Store"), [0, 0, 0, 1, .. "Bud1"u8, .. new byte[6000]]); File.WriteAllBytes(Path.Combine(folder, "._Lease.pdf"), [0, 5, 0x16, 7, 0, 2, 0, 0, .. new byte[4000]]);
                File.WriteAllText(Path.Combine(folder, "Thumbs.db"), "x"); File.WriteAllText(Path.Combine(folder, "desktop.ini"), "[.ShellClassInfo]"); File.WriteAllBytes(Path.Combine(folder, "~$Report.docx"), new byte[162]);
                File.WriteAllText(Path.Combine(folder, "Lease.pdf.why.txt"), "Do not open this file. The file was changed after it was sealed.\n");
                foreach (var f in Directory.GetFiles(folder)) Aged(f, 48);
            }
            string drop = Path.Combine(SealBox(h), "Drop here"), incoming = Path.Combine(CheckBox(h), "Incoming");
            foreach (var f in Directory.GetFiles(drop)) File.Delete(f);
            Litter(drop); Litter(incoming); var sealing = Pass(h, now); var checking = Look(h, now);
            Expect("624 what the computer and Office leave behind is never sealed, never judged and never spoken of", In(h, "seal", "Drop here").Length == 6 && In(h, "check", "Incoming").Length == 6 && sealing.Notes!.Count == 0 && checking.Notes!.Count == 0 && sealing.Waiting == 0 && checking.Waiting == 0,
                string.Join(" | ", sealing.Notes!.Concat(checking.Notes!).Select(x => x.Text)));
            foreach (var f in Directory.GetFiles(incoming)) File.Delete(f);

            // The same names on a file that is a document after all.
            foreach (var name in new[] { "README.txt", "status.txt", "~Invoice.pdf", "Invoice.pdf.part", ".Invoice.pdf", "~$Invoice.docx", "._Invoice.pdf", "Invoice.why.txt" }) Arrive(h, name, "%PDF " + new string('x', 2000));
            var judged = Look(h, now);
            Expect("625 a document in Incoming cannot escape the check by its name: all eight are turned away with a reason", In(h, "check", "Incoming").Length == 0 && judged.Problems == 8 && In(h, "check", "Rejected").Count(f => !f.EndsWith(".why.txt.why.txt")) >= 15, string.Join(" ", In(h, "check", "Incoming")));
            var held = Path.Combine(incoming, "Coming.pdf.part"); File.WriteAllText(held, "%PDF"); var waiting = Look(h, Time.Now());
            Expect("626 a file still arriving in Incoming is not judged yet", File.Exists(held) && waiting.Notes!.Count == 0);
        }

        // ===================================================================================================== a copy of the authority
        {
            var c = Company("copy", now); var usb = Path.Combine(top, "copy", "usb"); Directory.CreateDirectory(usb);
            Home leasing = Join(c, "copy", "Leasing", "leasing", now), sales = Join(c, "copy", "Sales", "sales", now);
            Expect("640 IT is told that there is no copy yet", Authority.List(c.It, now).Any(l => l.Contains("NO COPY")));
            Expect("641 a copy is never put in the company share, beside the authority or in a folder that is not there", Try(() => Authority.Backup(c.It, Path.Combine(c.Share, "Trust"), now)).Contains("company share")
                && Try(() => Authority.Backup(c.It, c.It.Trust, now)).Contains("lost with them") && Try(() => Authority.Backup(c.It, usb + "x", now)).Contains("no folder") && Directory.GetFiles(usb).Length == 0);
            var told = Authority.Backup(c.It, usb, now, out var code); Said.Add(told); var copy = Directory.GetFiles(usb).Single(); var text = File.ReadAllText(copy);
            var keyBytes = Regex.Replace(File.ReadAllText(c.It.CaKey), "-----[^-]+-----|\\s", "");
            Expect("642 the copy is one file that shows nothing of the key, and the code is told once and kept nowhere", told.Contains(code) && !text.Contains(keyBytes[20..60]) && !text.Contains("PRIVATE") && !Directory.GetFiles(top, "*", SearchOption.AllDirectories).Any(f => File.ReadAllText(f).Contains(code)) && Regex.IsMatch(code, "^([0-9A-HJKMNP-TV-Z]{5} ){5}[0-9A-HJKMNP-TV-Z]{5}\\z"));
            Authority.Backup(c.It, usb, now, out var other);
            Expect("643 a second copy the same day gets its own name and its own code", Directory.GetFiles(usb).Length == 2 && other != code && Authority.List(c.It, now).Any(l => l.Contains("last copy of this authority was made on")));
            if (!OperatingSystem.IsWindows()) Expect("643b only its owner can read the copy", File.GetUnixFileMode(copy) == (UnixFileMode.UserRead | UnixFileMode.UserWrite));

            // Life goes on after the copy: one department is withdrawn, a new one is approved, the list is renewed, a checking computer hears of it all.
            var finance = Join(c, "copy", "Finance R&D", "finance", now.AddDays(1));
            Authority.Revoke(c.It, "Sales", null, "laptop lost", 30, now.AddDays(2)); for (var d = 3; d < 9; d++) Boxes.RunAuthorityHelperOnce(c.It, now.AddDays(d));
            string Seal(Home h, string d) { var f = Path.Combine(h.Root, "x.pdf"); File.WriteAllText(f, "%PDF " + d); return Sealer.Seal(f, Department.Load(h, d), new Dictionary<string, string> { ["Made by"] = "J", ["Made for"] = "T", ["What it is"] = "W" }, f + ".sealed.pdf", sealedAt: now.AddDays(1).AddHours(1)); }
            string fromSales = Seal(sales, "Sales"), fromFinance = Seal(finance, "Finance R&D"), seen = Path.Combine(top, "copy", "seen.json"); var later = now.AddDays(9);
            string Checked(string file, DateTimeOffset at) { try { return Checker.Check(file, TrustPolicy.FromFolder(Path.Combine(c.Share, "Trust"), at, [c.Pin], seen), at).Status; } catch (SealException e) { return e.Message; } }
            Expect("644 before the loss: one withdrawn, one fine, and IT is told the copy is behind", Checked(fromSales, later) == "REVOKED" && Checked(fromFinance, later) == "VERIFIED" && Authority.List(c.It, later).Any(l => l.Contains("1 certificate was issued since")));
            var number = RevocationList.NumberOf(File.ReadAllText(c.It.RevokedList))!.Value;
            Expect("645 an authority that is still there is never written over", Try(() => Authority.Restore(c.It, copy, code, null, null, later)).Contains("already has an authority"));

            Directory.Delete(c.It.Root, true); var fresh = new Home(Path.Combine(top, "copy", "new computer")); var typed = code.ToLowerInvariant().Replace(' ', '-').Replace('0', 'o').Replace('1', 'l');
            Expect("646 a wrong code, half a code and the other copy's code open nothing, and nothing is written", Try(() => Authority.Restore(fresh, copy, other, null, null, later)).Contains("does not open") && Try(() => Authority.Restore(fresh, copy, code[..20], null, null, later)).Contains("I read")
                && Try(() => Authority.Restore(fresh, copy, "", null, null, later)).Contains("I read 0") && !Directory.Exists(fresh.Root));
            var bent = Path.Combine(usb, "bent"); var bad = 0;
            foreach (var (from, to) in new[] { ("IT Department", "XX Department"), ("\"v\":1", "\"v\":2"), ("\"kind\":\"sonset", "\"kind\":\"xonset"), ("\"made_at\":\"2", "\"made_at\":\"3"), (text[(text.IndexOf("\"data\":\"") + 8)..][..8], "\"AAAAAAA") })
            { File.WriteAllText(bent, text.Replace(from, to)); if (text.Contains(from) && Try(() => Authority.Restore(fresh, bent, code, null, null, later)).Length > 0) bad++; }
            foreach (var junk in new[] { "", "x", "[]", "{}", "{\"kind\":\"sonset-authority-copy\",\"v\":1}" }) { File.WriteAllText(bent, junk); if (Try(() => Authority.Restore(fresh, bent, code, null, null, later)).Length > 0) bad++; }
            Expect("647 a copy that was changed anywhere, or is something else, is refused", bad == 10 && !Directory.Exists(fresh.Root), bad.ToString());
            Directory.Move(c.Share, c.Share + " away");
            Expect("648 without the share nothing is put back, because a withdrawal could be forgotten", Try(() => Authority.Restore(fresh, copy, code, null, null, later)).Contains("nothing was put back") && !Directory.Exists(fresh.Root));
            Directory.CreateDirectory(Path.Combine(c.Share, "Trust")); var stranger = Company("copy stranger", now); File.Copy(stranger.It.RevokedList, Path.Combine(c.Share, "Trust", "revoked.json"));
            Expect("649 nor when the share holds somebody else's list", Try(() => Authority.Restore(fresh, copy, code, null, null, later)).Contains("nothing was put back")); Directory.Delete(c.Share, true); Directory.Move(c.Share + " away", c.Share);

            File.Copy(stranger.It.CaPem, Path.Combine(c.Share, "Certificates", "stranger.pem")); File.WriteAllText(Path.Combine(c.Share, "Certificates", "junk.pem"), "x");
            var back = Authority.Restore(fresh, copy, typed, null, null, later); Said.Add(back); var list = JsonNode.Parse(File.ReadAllText(fresh.RevokedList))!;
            Expect("650 with the paper's code, typed carelessly, the authority is back with a higher list number", (int)list["number"]! == number + 1 && Files.ReadSmallText(Path.Combine(c.Share, "Trust", "revoked.json")) == File.ReadAllText(fresh.RevokedList), back);
            Expect("651 the checking computer that saw the newest list accepts the next one, and the withdrawal made after the copy still counts", Checked(fromSales, later.AddDays(1)) == "REVOKED" && Checked(fromFinance, later.AddDays(1)) == "VERIFIED", Checked(fromFinance, later.AddDays(1)));
            Expect("652 the department approved after the copy is known again, and nothing foreign is", back.Contains("after the copy was made: Finance R&D.") && ((JsonArray)JsonNode.Parse(File.ReadAllText(fresh.IssuedList))!).Count == 3 && Authority.List(fresh, later).Any(l => l.Contains("1 certificate was issued since")));
            Authority.Revoke(fresh, "Finance R&D", null, "gone", 30, later.AddDays(1));
            Expect("653 and can be withdrawn by name", Checked(fromFinance, later.AddDays(2)) == "REVOKED");
            var hr = Join((fresh, c.Share, c.Pin), "copy", "HR", "hr", later.AddDays(2));
            Expect("654 the authority approves new departments again", Checked(Seal2(hr, "HR", later.AddDays(2)), later.AddDays(3)) == "VERIFIED");
            string Seal2(Home h, string d, DateTimeOffset at) { var f = Path.Combine(h.Root, "x.pdf"); File.WriteAllText(f, "%PDF " + d); return Sealer.Seal(f, Department.Load(h, d), new Dictionary<string, string> { ["Made by"] = "J", ["Made for"] = "T", ["What it is"] = "W" }, f + ".sealed.pdf", sealedAt: at.AddHours(1)); }

            // The share moved, the command line, and a company that has no share at all.
            var moved = Path.Combine(top, "copy", "share moved"); Directory.Move(c.Share, moved); var third = new Home(Path.Combine(top, "copy", "third"));
            CliApp.Input = new StringReader(code + "\n"); var run = cli(["authority", "restore", "--from", copy, "--share", moved, "--home", third.Root]);
            Expect("655 on the command line it asks for the code, and takes the share's new place", run.Code == 0 && run.Out.Contains("recovery code from the paper") && !run.Out.Contains(code) && File.ReadAllText(third.ShareFile) == moved && Authority.ShareHasNewest(third), run.Out + run.Err);
            CliApp.Input = new StringReader("");
            Expect("656 no answer is a refusal", cli(["authority", "restore", "--from", copy, "--home", Path.Combine(top, "copy", "fourth")]).Code == 2);
            var alone = NewIt("alone"); Home NewIt(string n) { var h = new Home(Path.Combine(top, "copy", n)); Authority.Init(h, "Small Company", "Office", 10, 30, now); return h; }
            Authority.Backup(alone, usb, now, out var aloneCode); var aloneCopy = Directory.GetFiles(usb, "*.authority").OrderBy(File.GetCreationTimeUtc).Last(); for (var d = 1; d < 4; d++) Authority.Publish(alone, now.AddDays(d), 30, null);
            var carried = Path.Combine(usb, "revoked.json"); File.Copy(alone.RevokedList, carried); var aloneNumber = RevocationList.NumberOf(File.ReadAllText(carried)); Directory.Delete(alone.Root, true);
            Expect("657 a company with no share is asked for its newest list, and goes on from it", Try(() => Authority.Restore(alone, aloneCopy, aloneCode, null, null, now.AddDays(4))).Contains("--list") && !File.Exists(alone.CaKey)
                && Try(() => Said.Add(Authority.Restore(alone, aloneCopy, aloneCode, null, carried, now.AddDays(4)))) == "" && RevocationList.NumberOf(File.ReadAllText(alone.RevokedList)) == aloneNumber + 1);
            Expect("658 somebody else's list is refused there too", Try(() => Authority.Restore(new Home(Path.Combine(top, "copy", "fifth")), aloneCopy, aloneCode, null, stranger.It.RevokedList, now.AddDays(4))).Contains("not signed by this authority"));
        }

        // ==================================================================================== files a seal would damage travel in a ZIP
        {
            var c = Company("carrier", now); var h = Join(c, "carrier", "Marketing", "dept", now); var id = Department.Load(h, "Marketing"); var work = Path.Combine(top, "carrier", "work"); Directory.CreateDirectory(work);
            var fields = new Dictionary<string, string> { ["Made by"] = "J. Smith", ["Made for"] = "Leasing team", ["What it is"] = "Table" }; string W(string n) => Path.Combine(work, n);
            byte[] table = [.. "Unit,Rent\r\n12,2400\r\n14,\u00E9\r\n"u8]; string Ok(string f) => Verdict(f, c.It.Trust, now);
            static (Carrier.Inner? Inner, byte[] Bytes) Opened(string f) { using var fs = File.OpenRead(f); var inner = Carrier.Open(fs, SealFormat.ReadTrailer(fs)?.BodyLength ?? fs.Length); if (inner == null) return (null, []); var b = new byte[inner.Length]; fs.Seek(inner.From, SeekOrigin.Begin); fs.ReadExactly(b); return (inner, b); }

            string csv = W("Rapport \u00E9quipe \u0627\u0644\u062A\u0633\u0648\u064A\u0642.csv"); File.WriteAllBytes(csv, table); File.SetLastWriteTime(csv, new DateTime(2026, 3, 4, 5, 6, 8)); var made = Sealer.Seal(csv, id, fields);
            Expect("660 a table travels in a ZIP named after it, is verified, and holds the very same bytes", made == csv + ".sealed.zip" && Ok(made) == "VERIFIED" && Opened(made) is var (i, b) && i!.Name == Path.GetFileName(csv) && b.SequenceEqual(table) && File.ReadAllBytes(csv).SequenceEqual(table), made);
            var whole = File.ReadAllBytes(made); var body = (int)SealFormat.ReadTrailer(made)!.BodyLength;
            Expect("661 the seal is the ZIP's own comment, so the file is a complete ZIP with nothing after it", whole[(body - 22)..(body - 18)].SequenceEqual("PK\u0005\u0006"u8.ToArray()) && System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(whole.AsSpan(body - 2)) == whole.Length - body);
            using (var zip = System.IO.Compression.ZipFile.OpenRead(made))
            { var o = W("net.csv"); System.IO.Compression.ZipFileExtensions.ExtractToFile(zip.Entries.Single(), o); Expect("662 .NET unpacks it: same name, bytes and date", zip.Entries[0].FullName == Path.GetFileName(csv) && File.ReadAllBytes(o).SequenceEqual(table) && zip.Entries[0].LastWriteTime.DateTime == new DateTime(2026, 3, 4, 5, 6, 8)); }
            if (OperatingSystem.IsMacOS())
            {
                var fine = new List<string>();
                foreach (var (tool, words) in new[] { ("/usr/bin/ditto", new[] { "-xk", made, W("ditto") }), ("/usr/bin/unzip", ["-q", made, "-d", W("unzip")]), ("/usr/bin/tar", ["-xf", made, "-C", W("tar")]) })
                {
                    Directory.CreateDirectory(W(Path.GetFileName(tool))); var start = new ProcessStartInfo(tool) { RedirectStandardError = true, RedirectStandardOutput = true }; foreach (var w in words) start.ArgumentList.Add(w);
                    using var p = Process.Start(start)!; var err = p.StandardError.ReadToEnd() + p.StandardOutput.ReadToEnd(); p.WaitForExit(); var got = Directory.GetFiles(W(Path.GetFileName(tool)));
                    if (p.ExitCode == 0 && err == "" && got.Length == 1 && NameLetters.Join(Path.GetFileName(got[0])) == Path.GetFileName(csv) && File.ReadAllBytes(got[0]).SequenceEqual(table)) fine.Add(tool); else fine.Add(tool + " FAILED " + err);
                }
                Expect("663 the Mac's own ditto, unzip and tar unpack it without a complaint", fine.All(x => !x.Contains("FAILED")), string.Join(" | ", fine));
            }
            // Signatures differ in length from one seal to the next. The ZIP's comment never may.
            var exact = Enumerable.Range(0, 60).Count(n => { var f = Sealer.Seal(csv, id, fields, W($"n{n}.zip")); var all = File.ReadAllBytes(f); var at = (int)SealFormat.ReadTrailer(f)!.BodyLength; return System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(all.AsSpan(at - 2)) == all.Length - at; });
            using (var rsa = RSA.Create(4096))
            {
                var ask = new CertificateRequest(Names.Build("Legal", null), rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSigningRequest(); using var cert = X509Certificate2.CreateFromPem(File.ReadAllText(Authority.SignRequest(c.It, ask, "Legal", 100, now)));
                var f = Sealer.Seal(csv, new KeyIdentity(cert, rsa), fields, W("rsa.zip")); var all = File.ReadAllBytes(f); var at = (int)SealFormat.ReadTrailer(f)!.BodyLength;
                Expect("664 sixty seals in a row and one with a long RSA key all fit their ZIP exactly", exact == 60 && Ok(f) == "VERIFIED" && System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(all.AsSpan(at - 2)) == all.Length - at, exact.ToString());
            }
            var passed = new List<int>(); for (var at = 0; at < body; at += at < 90 || at > body - 130 ? 1 : 7) { var bent = (byte[])whole.Clone(); bent[at] ^= 1; File.WriteAllBytes(W("bent.zip"), bent); if (Ok(W("bent.zip")) == "VERIFIED") passed.Add(at); }
            Expect("665 one changed bit anywhere in the ZIP fails the check", passed.Count == 0, string.Join(" ", passed));

            // Which kinds hold a seal themselves. Real beginnings, and texts that only look like them.
            byte[][] holds = [[.. "%PDF-1.7\n"u8], [.. "{\\rtf1\\ansi x"u8], [.. "PK\u0003\u0004"u8, .. new byte[30]], [0xFF, 0xD8, 0xFF, 0xE0, .. new byte[20]], [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, .. new byte[20]], [.. "II*\0"u8, .. new byte[20]], [0, 0, 0, 0x1C, .. "ftypmp42"u8, .. new byte[20]], [.. "GIF89a"u8, .. new byte[20]], [.. "BM"u8, .. new byte[30]], [.. "RIFF\u0001\0\0\0WAVEfmt "u8, .. new byte[20]], [.. "8BPS\0\u0001"u8, .. new byte[20]]];
            byte[][] carried = [.. new[] { "", "x", "Unit,Rent\n", "BMW price list for the fleet", "GIF89a is an old picture format", "RIFF is a format WAVE uses", "FORMS AND AIFF NOTES of the day", "8BPS starts a Photoshop file", "<html><body>x</body></html>", "{\"a\":1}", "PK is short for a name, not a ZIP" }.Select(Encoding.UTF8.GetBytes), [0x1F, 0x8B, 8, .. new byte[20]], [0xCA, 0xFE, 0xBA, 0xBE, .. new byte[20]], [.. "MZ"u8, .. new byte[30]], [0xD0, 0xCF, 0x11, 0xE0, .. new byte[20]], new byte[40]];
            Expect("666 only kinds that were seen to open unchanged hold a seal themselves; everything else is carried", holds.All(x => Carrier.HoldsSeal(x)) && carried.All(x => !Carrier.HoldsSeal(x)), string.Join(" ", carried.Select((x, n) => Carrier.HoldsSeal(x) ? n : -1).Where(n => n >= 0)));

            var pdf = W("Lease.pdf"); File.WriteAllText(pdf, "%PDF-1.4 lease"); var sealedPdf = Sealer.Seal(pdf, id, fields);
            Expect("667 a PDF keeps its name and its first bytes, as before", sealedPdf == W("Lease.sealed.pdf") && Ok(sealedPdf) == "VERIFIED" && File.ReadAllBytes(sealedPdf).AsSpan().StartsWith(File.ReadAllBytes(pdf)));
            var asked = Sealer.Seal(csv, id, fields, W("Out.csv"));
            Expect("668 a name that was asked for gets the ending it needs, and an existing file there is not replaced", asked == W("Out.csv.zip") && !File.Exists(W("Out.csv")) && Try(() => Sealer.Seal(csv, id, fields, W("Out.csv"))).Contains("already exists"));
            var longer = new Dictionary<string, string>(fields) { ["Edits"] = "Two rows were added on Monday and the totals were checked twice" };
            var again = Sealer.Seal(made, id, longer, W("again.zip"), replace: true); var all2 = File.ReadAllBytes(again); var at2 = (int)SealFormat.ReadTrailer(again)!.BodyLength;
            Expect("669 sealing it again opens the ZIP first, so nothing is ever a ZIP in a ZIP", Ok(again) == "VERIFIED" && Opened(again) is var (i2, b2) && i2!.Name == Path.GetFileName(csv) && b2.SequenceEqual(table) && System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(all2.AsSpan(at2 - 2)) == all2.Length - at2 && Try(() => Sealer.Seal(made, id, fields, W("no.zip"))).Contains("already carries a seal"));

            // A text file that was sealed before this change, with the seal at its own end.
            var before = Clone(made, table); var oldStyle = W("old.sealed.csv"); File.WriteAllBytes(oldStyle, before);
            byte[] Clone(string any, byte[] content)
            {
                var o = new JsonObject { ["v"] = 2, ["file_sha256"] = Crypto.Sha256Hex(content).ToLowerInvariant(), ["file_size"] = content.Length, ["sealed_at"] = Time.Iso(now), ["claims"] = new JsonObject { ["Made by"] = "J", ["Made for"] = "T", ["What it is"] = "W" }, ["signer_sha256"] = Crypto.Sha256Hex(id.Certificate).ToLowerInvariant() };
                return [.. content, .. SealFormat.BuildTrailer(Encoding.ASCII.GetBytes(new JsonObject { ["signed"] = o, ["signature"] = Convert.ToBase64String(id.Sign(Canonical.Bytes(o))), ["cert"] = id.Certificate.ExportCertificatePem() }.ToJsonString()))];
            }
            var mended = Sealer.Seal(oldStyle, id, fields, replace: true);
            Expect("670 a text sealed the old way is still verified, and sealing it again gives the clean file in a ZIP", Ok(oldStyle) == "VERIFIED" && Ok(mended) == "VERIFIED" && mended.EndsWith("old.sealed.csv.sealed.zip") && Opened(mended).Bytes.SequenceEqual(table));

            var names = new[] { ("CON.txt", "_CON.txt"), ("a<b>c?.txt", "a_b_c_.txt"), ("end. ", "end"), ("x\u202Egpj.txt", "x_gpj.txt"), ("e\u0301.txt", "\u00E9.txt"), ("..", "file"), ("../../x.txt", ".._.._x.txt") };
            Expect("671 the name inside is safe to unpack anywhere", names.All(n => Carrier.SafeName(n.Item1) == n.Item2), string.Join(" ", names.Select(n => Carrier.SafeName(n.Item1))));
            File.WriteAllBytes(W("empty.log"), []); var empty = Sealer.Seal(W("empty.log"), id, fields);
            Expect("672 an empty file can be sealed, and one too large for a ZIP is refused in plain words", Ok(empty) == "VERIFIED" && Opened(empty).Inner is { Length: 0 } && Try(() => Carrier.Write(Stream.Null, 0, 5L << 30, "x", DateTime.Now, false, 0, Stream.Null)).Contains("over 4 GB"));
            using (var other = System.IO.Compression.ZipFile.Open(W("theirs.zip"), System.IO.Compression.ZipArchiveMode.Create)) System.IO.Compression.ZipFileExtensions.CreateEntryFromFile(other, csv, "a.csv", System.IO.Compression.CompressionLevel.NoCompression);
            var theirs = Sealer.Seal(W("theirs.zip"), id, fields); var trick = (byte[])whole[..body].Clone(); trick[31] = (byte)'/'; File.WriteAllBytes(W("trick.zip"), trick);
            var trick2 = (byte[])trick.Clone(); trick2[body - 22 - (System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(whole.AsSpan(26))) + 1] = (byte)'/'; File.WriteAllBytes(W("trick2.zip"), trick2);   // the same bad name in both places
            var trick3 = (byte[])whole[..body].Clone(); trick3[body - 22 - 5] = (byte)'x'; File.WriteAllBytes(W("trick3.zip"), trick3);   // a second name that is harmless but not the same
            Expect("673 somebody's own ZIP is a file like any other: sealed at its end and never taken for a carrier", theirs == W("theirs.sealed.zip") && Ok(theirs) == "VERIFIED" && Opened(theirs).Inner == null && Opened(W("trick.zip")).Inner == null && Opened(W("trick2.zip")).Inner == null && Opened(W("trick3.zip")).Inner == null && trick2.Count(x => x == (byte)'/') >= 2);
            if (!OperatingSystem.IsWindows()) { File.WriteAllText(W("run.sh"), "#!/bin/sh\n"); File.SetUnixFileMode(W("run.sh"), (UnixFileMode)0x1ED); using var z = System.IO.Compression.ZipFile.OpenRead(Sealer.Seal(W("run.sh"), id, fields)); using var y = System.IO.Compression.ZipFile.OpenRead(made); Expect("674 a script stays a program when it is unpacked, and a table does not become one", z.Entries[0].ExternalAttributes >> 16 == unchecked((int)0xFFFF81ED) && y.Entries[0].ExternalAttributes >> 16 == unchecked((int)0xFFFF81A4), z.Entries[0].ExternalAttributes.ToString("X")); }

            // Every way in: the box, the command line, the window's words.
            foreach (var f in new[] { "Prices.csv", "Lease.pdf", "Old.zip" }) Drop(h, f, f.EndsWith("pdf") ? "%PDF-1.4" : "Unit,Rent"); File.Copy(made, Path.Combine(SealBox(h), "Drop here", "Kept.csv.sealed.zip")); Aged(Path.Combine(SealBox(h), "Drop here", "Kept.csv.sealed.zip"));
            var box = Pass(h, now); var sealedNames = In(h, "seal", "Sealed");
            Expect("675 the Seal box names each copy rightly and says which one is in a ZIP", sealedNames.SequenceEqual(["Kept.csv.sealed.zip", "Lease.sealed.pdf", "Old.zip.sealed.zip", "Prices.csv.sealed.zip"]) && box.Notes!.Any(x => x.Text == "Sealed Prices.csv in a ZIP") && box.Notes!.Any(x => x.Text == "Sealed Lease.pdf") && box.Notes!.Any(x => x.Text.Contains("Kept.csv.sealed.zip was already sealed")), string.Join(" ", sealedNames));
            foreach (var f in sealedNames) File.Copy(Path.Combine(SealBox(h), "Sealed", f), Path.Combine(CheckBox(h), "Incoming", f)); foreach (var f in Directory.GetFiles(Path.Combine(CheckBox(h), "Incoming"))) Aged(f);
            Look(h, now); Expect("676 and the Check box passes all four", In(h, "check", "Verified").Length == 4, string.Join(" ", In(h, "check", "Rejected")));
            File.WriteAllText(W("cli.txt"), "words"); var run = cli(["seal", W("cli.txt"), "--made-by", "J", "--made-for", "T", "--what", "W", "--home", h.Root]);
            Expect("677 the command line says that it travels in a ZIP", run.Code == 0 && run.Out.Contains("cli.txt as cli.txt.sealed.zip") && run.Out.Contains("travels in a ZIP") && !cli(["seal", W("Lease.pdf"), "--out", W("L2.pdf"), "--made-by", "J", "--made-for", "T", "--what", "W", "--home", h.Root]).Out.Contains("ZIP"), run.Out + run.Err);

            // The content record is about the words, so a copy that was taken out of its ZIP is still known.
            var letter = W("Letter.txt"); File.WriteAllText(letter, "Dear tenant,\nthe rent for 12 Example Street is 2400 dollars a month from March 2027.\nHeat and water are included and electricity is paid by the tenant.\nOne parking space behind the building comes with the unit.\nRegards, the leasing team\n");
            var sealedLetter = Sealer.Seal(letter, id, fields); var record = SonsetSeal.Content.ContentRecord.Make(sealedLetter, id, out var why); var store = new Home(Path.Combine(top, "carrier", "store"));
            if (record != null) SonsetSeal.Content.RecordStore.Keep(store, record, false);
            var policy = TrustPolicy.FromFolder(c.It.Trust, now); var plain = SonsetSeal.Content.ContentMatch.Find(letter, store, policy, now); File.WriteAllText(W("Letter 2.txt"), File.ReadAllText(letter).Replace("2400", "2900")); var other2 = SonsetSeal.Content.ContentMatch.Find(W("Letter 2.txt"), store, policy, now);
            Expect("678 the file taken out of its ZIP is recognised by its content, and a changed one is found out", record != null && plain.Code == "MATCH" && other2.Code == "DIFFERENT", $"{why} {plain.Code} {other2.Code}");
            Expect("679 nothing is left behind in the temporary folder", Directory.GetDirectories(Path.GetTempPath(), "sonsetseal-*").All(d => !Guid.TryParseExact(Path.GetFileName(d)["sonsetseal-".Length..], "N", out _)));   // not by "?": it also matches the shorter name of the folder these tests run in

            // A name that only sealed files have, on a file without a seal, in a watched folder.
            var watched = Path.Combine(top, "carrier", "watched"); Directory.CreateDirectory(watched); var settings = Path.Combine(CheckBox(h), "settings.json"); var set = (JsonObject)JsonNode.Parse(File.ReadAllText(settings))!; set["also_watch"] = new JsonArray(watched); File.WriteAllText(settings, set.ToJsonString());
            File.WriteAllText(Path.Combine(watched, "Lease.sealed.pdf"), "%PDF stripped"); File.WriteAllText(Path.Combine(watched, "Holiday.pdf"), "%PDF mine"); foreach (var f in Directory.GetFiles(watched)) Aged(f);
            var one = Look(h, now); var two = Look(h, now);
            Expect("680 a file named like a sealed one that carries no seal is spoken of once and left where it is; other files are left alone", one.Notes!.Count(x => x.Alert && x.Text.Contains("named like a sealed file")) == 1 && one.Notes!.Count == 1 && two.Notes!.Count == 0 && Directory.GetFiles(watched).Length == 2, string.Join(" | ", one.Notes!.Select(x => x.Text)));
        }

        // ==================================================================================== a computer is lost: what it sealed before that day stays good
        {
            var every = SealNotes.Every; SealNotes.Every = zero; DateTimeOffset Day(double d) => now.AddDays(d);
            var c = Company("lost", now); var h = Join(c, "lost", "Marketing", "dept", now); var s = Join(c, "lost", "Sales", "sales", now); var k = Join(c, "lost", "Legal", "legal", now); Look(k, now); var fields = new Dictionary<string, string> { ["Made by"] = "J. Smith", ["Made for"] = "Leasing team", ["What it is"] = "Lease" };
            var work = Path.Combine(top, "lost", "work"); Directory.CreateDirectory(work); string W(string n) => Path.Combine(work, n); var notes = Path.Combine(c.Share, "Requests", "Seals"); string Ledger(string serial) => Path.Combine(c.It.Authority, "seals", serial + ".txt");
            string Out(Home x, string n) => Path.Combine(SealBox(x), "Sealed", n); CheckResult See(string f, double d) => Checker.Check(f, TrustPolicy.FromFolder(c.It.Trust, Day(d)), Day(d)); string Serial(Home x, string n) => Crypto.NormSerial(Department.Load(x, n).Certificate.SerialNumber);
            string HelperLog() => File.ReadAllText(Path.Combine(Boxes.AuthorityHelperFolder(c.It), "log.txt"));

            Drop(h, "Lease.pdf"); Drop(h, "Report.csv", "Unit,Rent"); Pass(h, now); Drop(s, "Offer.pdf"); Pass(s, now);
            var note = File.ReadAllText(Directory.GetFiles(notes, Serial(h, "Marketing") + "*").Single()); var hash = Crypto.Sha256Hex(File.ReadAllBytes(Out(h, "Lease.sealed.pdf"))[..12]).ToLowerInvariant();
            Expect("681 a department's note holds fingerprints of its seals: no file name, no field, no fingerprint of the file", Directory.GetFiles(notes).Length == 2 && !note.Contains("Lease") && !note.Contains("Leasing") && !note.Contains("Report") && !note.Contains(hash) && JsonNode.Parse(note)!["signed"]!["seals"]!.AsArray().Count == 2, note[..200]);
            Boxes.RunAuthorityHelperOnce(c.It, Day(0.01)); Boxes.RunAuthorityHelperOnce(c.It, Day(0.02));
            Expect("682 the authority writes each seal down once, with its own time", File.ReadAllLines(Ledger(Serial(h, "Marketing"))) is { Length: 2 } l2 && l2.All(x => x.StartsWith(Time.Iso(Day(0.01)))) && Regex.Matches(HelperLog(), "SEALS NOTED  3").Count == 1 && Authority.List(c.It, Day(0.02)).Any(x => x.Contains("3 seals are on record")), HelperLog());

            // Day 3: the computer is stolen. Day 4: the thief seals a file with a date before that, and the note even reaches the share. A file of day 2 never had a note.
            var id = Department.Load(h, "Marketing"); File.WriteAllText(W("forged.pdf"), "%PDF pay this account"); File.WriteAllText(W("quiet.pdf"), "%PDF made on a plane");
            var quiet = Sealer.Seal(W("quiet.pdf"), id, fields, null, sealedAt: now); var forged = Sealer.Seal(W("forged.pdf"), id, fields, null, sealedAt: now.AddDays(-1) < Department.Load(h, "Marketing").Certificate.NotBefore ? now : now.AddDays(-1));
            SealNotes.Add(h, forged, id, Day(4)); SealNotes.Send(h, c.Share, zero); Boxes.RunAuthorityHelperOnce(c.It, Day(4));
            Expect("683 before anybody knows, the thief's file passes, as it must", See(forged, 4.1).Ok && File.ReadAllLines(Ledger(Serial(h, "Marketing"))).Length == 3);
            var said = Authority.Revoke(c.It, "Marketing", null, "laptop stolen", 30, Day(5), Day(3)); var good = See(Out(h, "Lease.sealed.pdf"), 5.1); var bad = See(forged, 5.1);
            Expect("684 withdrawn from the day of the theft: what was on record before stays good, and the check says why", said.Contains("2 of its seals were on record") && good.Ok && good.Reason.Contains("was withdrawn as a signer") && good.Reason.Contains("so this file is still good") && See(Out(h, "Report.csv.sealed.zip"), 5.1).Ok, said + " / " + good.Reason);
            Expect("685 the backdated file of the thief is refused, and so is a file nobody had noted", bad.Status == "REVOKED" && bad.Reason.Contains("was not on the company's record before") && See(quiet, 5.1).Status == "REVOKED", bad.Status + " " + bad.Reason);
            var changed = File.ReadAllBytes(Out(h, "Lease.sealed.pdf")); changed[6] ^= 1; File.WriteAllBytes(W("changed.pdf"), changed);
            Expect("686 a kept file that was changed is refused like any other", See(W("changed.pdf"), 5.1).Status == "CHANGED");

            // Withdrawn in a hurry first, the day only later. Then an earlier day.
            Authority.Revoke(c.It, "Sales", null, null, 30, Day(5)); var hurry = See(Out(s, "Offer.sealed.pdf"), 5.1).Status; var later = Authority.Revoke(c.It, "Sales", null, null, 30, Day(6), Day(3));
            Expect("687 a day can be named after the withdrawal, and the files from before are good again", hurry == "REVOKED" && later.Contains("stays withdrawn") && See(Out(s, "Offer.sealed.pdf"), 6.1).Ok && See(Out(h, "Lease.sealed.pdf"), 6.1).Ok && Authority.List(c.It, Day(6)).Count(x => x.StartsWith("WITHDRAWN") && x.Contains("from ")) == 2, later);
            var tight = Authority.Revoke(c.It, "Sales", null, null, 30, Day(6), now.AddDays(-2));
            Expect("688 an earlier day takes them back, in plain words", tight.Contains("Nothing it sealed was on record here before") && See(Out(s, "Offer.sealed.pdf"), 6.1).Status == "REVOKED" && Try(() => Authority.Revoke(c.It, "Sales", null, null, 30, Day(6))).Contains("already withdrawn"));
            File.WriteAllText(W("late.pdf"), "%PDF late"); var late = Sealer.Seal(W("late.pdf"), id, fields); SealNotes.Add(h, late, id, Day(7)); SealNotes.Send(h, c.Share, zero); Boxes.RunAuthorityHelperOnce(c.It, Day(7));
            Expect("689 a withdrawn department's notes are not taken any more", File.ReadAllLines(Ledger(Serial(h, "Marketing"))).Length == 3 && HelperLog().Contains("NOTE IGNORED"));

            // The way it reaches a checking computer.
            foreach (var (f, n) in new[] { (Out(h, "Lease.sealed.pdf"), "Lease.sealed.pdf"), (forged, "Pay.sealed.pdf") }) { File.Copy(f, Path.Combine(CheckBox(k), "Incoming", n)); Aged(Path.Combine(CheckBox(k), "Incoming", n)); }
            var keptFile = Authority.KeptIn(Path.Combine(c.Share, "Trust"), Authority.ReadRevoked(c.It).Single(e => e.Name == "Marketing").Kept!); var away = W("kept away.txt"); File.Move(keptFile, away);
            var r1 = Look(k, Day(7.1)); var stays = In(k, "check", "Incoming").SequenceEqual(["Lease.sealed.pdf", "Pay.sealed.pdf"]) && r1.Notes!.All(n => n.Alert);
            File.WriteAllText(keptFile, File.ReadAllText(away) + SealNotes.Id(Canonical.Bytes(JsonNode.Parse(SealFormat.ReadTrailer(forged)!.Payload)!["signed"]!)) + "\n"); Look(k, Day(7.1)); var swapped = In(k, "check", "Verified").Length == 0;
            File.Move(away, keptFile, true); Look(k, Day(7.1));
            Expect("690 while the list of kept files is missing nothing is confirmed, and one that somebody added a line to is no list", stays && swapped, string.Join(" | ", r1.Notes!.Select(n => n.Text)));
            Expect("691 when the real list arrives, the Check box passes the old file and rejects the thief's", In(k, "check", "Verified").SequenceEqual(["Lease.sealed.pdf"]) && In(k, "check", "Rejected").Contains("Pay.sealed.pdf") && In(k, "check", "Incoming").Length == 0, string.Join(" ", In(k, "check", "Incoming")));

            var here = W("trust copy"); Directory.CreateDirectory(Path.Combine(here, "Kept")); foreach (var f in new[] { "ca.pem", "revoked.json" }) File.Copy(Path.Combine(c.It.Trust, f), Path.Combine(here, f));
            foreach (var f in Directory.GetFiles(Path.Combine(c.It.Trust, "Kept"))) File.WriteAllText(Path.Combine(here, "Kept", Path.GetFileName(f)), File.ReadAllText(f) + SealNotes.Id(Canonical.Bytes(JsonNode.Parse(SealFormat.ReadTrailer(forged)!.Payload)!["signed"]!)) + "\n");
            Expect("691b a line added to the list on the checking computer itself helps the thief nothing", Verdict(forged, here, Day(7.2)) == "CANNOT_CONFIRM" && Verdict(forged, c.It.Trust, Day(7.2)) == "REVOKED", Verdict(forged, here, Day(7.2)));

            // Notes that are not what they seem, beside a good one.
            var other = Company("lost2", now); var o = Join(other, "lost2", "Marketing", "dept", now); File.WriteAllText(W("theirs.pdf"), "%PDF theirs"); var oid = Department.Load(o, "Marketing"); SealNotes.Add(o, Sealer.Seal(W("theirs.pdf"), oid, fields), oid, Day(8));
            foreach (var f in Directory.GetFiles(SealNotes.Local(o), "*.json")) File.Copy(f, Path.Combine(notes, Path.GetFileName(f)));
            var lid = Department.Load(k, "Legal"); File.WriteAllText(W("fine.pdf"), "%PDF fine"); var fine = Sealer.Seal(W("fine.pdf"), lid, fields); SealNotes.Add(k, fine, lid, Day(8)); var mine = Directory.GetFiles(SealNotes.Local(k), "*.json").Single();
            File.WriteAllText(Path.Combine(notes, "00AA-20261222-1.json"), File.ReadAllText(mine).Replace("\"v\":1", "\"v\": 1").Replace(SealNotes.Id(Canonical.Bytes(JsonNode.Parse(SealFormat.ReadTrailer(fine)!.Payload)!["signed"]!)), new string('a', 64)));
            File.WriteAllText(Path.Combine(notes, "00AB-20261222-1.json"), "{"); File.WriteAllText(Path.Combine(notes, "00AC-20261222-1.json"), new string(' ', 300_000)); File.WriteAllText(Path.Combine(notes, "..odd name.json"), "x");
            if (!OperatingSystem.IsWindows()) File.CreateSymbolicLink(Path.Combine(notes, "00AD-20261222-1.json"), mine);
            var before = HelperLog().Length; SealNotes.Send(k, c.Share, zero); Boxes.RunAuthorityHelperOnce(c.It, Day(8)); Boxes.RunAuthorityHelperOnce(c.It, Day(8.01)); var ignored = Regex.Matches(HelperLog()[before..], "NOTE IGNORED").Count;
            Expect("692 another company's note, a changed one, rubbish, a huge one and a link are passed over once, and the good one is taken", ignored == (OperatingSystem.IsWindows() ? 4 : 5) && File.ReadAllLines(Ledger(Serial(k, "Legal"))).Length == 1 && Directory.GetFiles(Path.Combine(c.It.Authority, "seals")).Length == 3, HelperLog()[before..]);

            // A computer clock that went back, a line cut short, and a second note file.
            File.AppendAllText(Ledger(Serial(k, "Legal")), "2027-01-0"); SealNotes.Most = 2; var made = new List<string>();
            for (var n = 0; n < 3; n++) { File.WriteAllText(W($"m{n}.pdf"), "%PDF m" + n); made.Add(Sealer.Seal(W($"m{n}.pdf"), lid, fields)); SealNotes.Add(k, made[^1], lid, Day(8)); }
            SealNotes.Most = 1000; SealNotes.Send(k, c.Share, zero); var back = Authority.NoteSeals(c.It, Day(7.5)).Added; var right = Authority.NoteSeals(c.It, Day(9)).Added;
            Expect("693 with the clock set back nothing is written down, and once it is right all of it is, on lines of their own", back == 0 && right == 3 && Directory.GetFiles(notes, Serial(k, "Legal") + "-*").Length == 2 && File.ReadAllLines(Ledger(Serial(k, "Legal"))).Count(x => x.Length == 85) == 4, $"{back} {right}");

            // The list itself.
            Expect("694 a withdrawal without a day is written exactly as it always was", new RevokedEntry("AB", "X", now, "y").ToJson().Select(p => p.Key).SequenceEqual(["serial", "name", "revoked_at", "reason"]));
            using (var ca = X509Certificate2.CreateFromPem(File.ReadAllText(c.It.CaPem))) using (var key = ECDsa.Create())
            {
                key.ImportFromPem(File.ReadAllText(c.It.CaKey)); var list = RevocationList.Create(key, "AB", now, 30, [new RevokedEntry("AB", "X", now, "y", now, "../../../ca")], 9).ToJsonString();
                Expect("695 a list that names a path where a fingerprint belongs is refused whole", RevocationList.Verify(list, ca, now, out _, out _) is { } why && why.Contains("cannot be read"));
            }
            Expect("696 a day that cannot be read or has not come is refused", Try(() => Authority.ParseLostOn("last week")).Contains("2026-12-18") && Try(() => Authority.Revoke(c.It, "Legal", null, null, 30, Day(9), Day(10))).Contains("has not come yet") && Authority.ParseLostOn("2026-12-18 14:30") - Authority.ParseLostOn("2026-12-18") == TimeSpan.FromHours(14.5));

            // The copy of the authority carries the record, and what came after the copy is read from the share again.
            var stick = Path.Combine(top, "lost", "stick"); Directory.CreateDirectory(stick); Authority.Backup(c.It, stick, Day(9), out var code); File.WriteAllText(W("after.pdf"), "%PDF after"); var after = Sealer.Seal(W("after.pdf"), lid, fields); SealNotes.Add(k, after, lid, Day(9)); SealNotes.Send(k, c.Share, zero);
            foreach (var f in Directory.GetFiles(Path.Combine(c.Share, "Trust", "Kept"))) File.Delete(f); var it2 = new Home(Path.Combine(top, "lost", "it2")); Authority.Restore(it2, Directory.GetFiles(stick).Single(), code, null, null, Day(10)); Boxes.RunAuthorityHelperOnce(it2, Day(10));
            Authority.Revoke(it2, "Legal", null, "stolen", 30, Day(12), Day(11)); CheckResult Now2(string f) => Checker.Check(f, TrustPolicy.FromFolder(Path.Combine(c.Share, "Trust"), Day(12.1)), Day(12.1));
            Expect("697 an authority put back from its copy still knows which files stay good, and learns the later ones", Now2(Out(h, "Lease.sealed.pdf")).Ok && Now2(fine).Ok && Now2(after).Ok && Now2(forged).Status == "REVOKED", Now2(Out(h, "Lease.sealed.pdf")).Reason + " / " + Now2(after).Reason);

            // The day a withdrawal holds from, when two lists tell of it: an authority put back from an older copy, an older list put back in the share, a computer left behind.
            var c4 = Company("lost4", now); var mk = Join(c4, "lost4", "Marketing", "dept", now); Join(c4, "lost4", "Sales", "sales", now); var mid = Department.Load(mk, "Marketing"); var shareList = Path.Combine(c4.Share, "Trust", "revoked.json");
            string Made(string n, double d) { File.WriteAllText(W(n + ".pdf"), "%PDF " + n); var f = Sealer.Seal(W(n + ".pdf"), mid, fields); SealNotes.Add(mk, f, mid, Day(d)); SealNotes.Send(mk, c4.Share, zero); Boxes.RunAuthorityHelperOnce(c4.It, Day(d)); return f; }
            string At(string f, double d) => Checker.Check(f, TrustPolicy.FromFolder(Path.Combine(c4.Share, "Trust"), Day(d)), Day(d)).Status;
            var early = Made("early", 1); var stolen = Made("stolen", 3); var stick4 = Path.Combine(top, "lost4", "stick"); Directory.CreateDirectory(stick4); Authority.Backup(c4.It, stick4, Day(4), out var code4);
            Authority.Revoke(c4.It, "Marketing", null, null, 30, Day(5), Day(4)); var wide = File.ReadAllText(shareList); var both = At(early, 5.1) + At(stolen, 5.1); Authority.Revoke(c4.It, "Marketing", null, null, 30, Day(6), Day(2));
            var back4 = new Home(Path.Combine(top, "lost4", "back")); Authority.Restore(back4, Directory.GetFiles(stick4).Single(), code4, null, null, Day(7)); Directory.Delete(Path.Combine(c4.Share, "Trust", "Kept"), true); Boxes.RunAuthorityHelperOnce(back4, Day(7.1));
            Expect("697b withdrawn with a day after the copy was made: the authority put back learns the day and the kept files from the share, and can give them again", both == "VERIFIEDVERIFIED" && At(early, 7.2) == "VERIFIED" && At(stolen, 7.2) == "REVOKED", both + " " + At(early, 7.2) + " " + At(stolen, 7.2));
            File.WriteAllText(shareList, wide); Boxes.RunAuthorityHelperOnce(back4, Day(7.3)); var once = At(stolen, 7.4); File.WriteAllText(shareList, wide); Boxes.RunAuthorityHelperOnce(back4, Day(9)); var signed9 = RevocationList.Dates(File.ReadAllText(shareList)).From;
            Expect("697c the authority's own older list with a wider day, put back in the share, is never signed again", once == "REVOKED" && At(stolen, 9.1) == "REVOKED" && At(early, 9.1) == "VERIFIED" && signed9 > Day(8.9), once + " " + At(stolen, 9.1));
            File.WriteAllText(c4.It.RevokedList, wide); Authority.Revoke(c4.It, "Sales", null, null, 30, Day(9.2)); var behind = At(stolen, 9.3) + At(early, 9.3);
            using (var ca = X509Certificate2.CreateFromPem(File.ReadAllText(c4.It.CaPem))) using (var key = ECDsa.Create())
            {
                key.ImportFromPem(File.ReadAllText(c4.It.CaKey)); var top4 = File.ReadAllText(shareList); var entries = RevocationList.Entries(top4); var wideDay = RevocationList.Entries(wide).Single();
                File.WriteAllText(shareList, RevocationList.Create(key, Crypto.NormSerial(ca.SerialNumber), Day(9.25), 30, entries.Select(e => e.Serial == wideDay.Serial ? wideDay : e).ToList(), RevocationList.NumberOf(top4)!.Value).ToJsonString());
                foreach (var f in Directory.GetFiles(Path.Combine(c4.It.Authority, "kept"))) File.Copy(f, Path.Combine(c4.Share, "Trust", "Kept", Path.GetFileName(f)), true);
                var tie = At(stolen, 9.35); Boxes.RunAuthorityHelperOnce(c4.It, Day(9.4));
                Expect("697d a computer left behind takes over the newer day before it signs, and of two lists with one number the stricter day counts", behind == "REVOKEDVERIFIED" && tie == "VERIFIED" && At(stolen, 9.5) == "REVOKED" && At(early, 9.5) == "VERIFIED", behind + " " + tie + " " + At(stolen, 9.5));
            }

            // The remarks as the window shows them, a year on: the certificate has run out and its department is withdrawn.
            Authority.Publish(c4.It, Day(400), 30, null); var old = Checker.Check(early, TrustPolicy.FromFolder(c4.It.Trust, Day(400.1)), Day(400.1)); var shown = (string)Desk.Shown(old, null)["reason"]!; Said.Add(shown);
            Expect("697e a year on, a kept file still passes, and both remarks read as plain sentences", old.Ok && shown.StartsWith("The seal is genuine and the file has not changed since. The certificate has expired since, but it was valid when the file was sealed. Marketing was withdrawn") && shown.EndsWith("so this file is still good.") && Regex.Matches(shown, "still good").Count == 1, old.Status + " " + shown);

            // Every way of sealing leaves a note, and a company without a share is left alone.
            var c3 = Company("lost3", now); var w = Join(c3, "lost3", "Studio", "dept", now); int Noted() => Directory.GetFiles(Path.Combine(c3.Share, "Requests", "Seals")).Sum(f => JsonNode.Parse(File.ReadAllText(f))!["signed"]!["seals"]!.AsArray().Count);
            File.WriteAllText(W("one.pdf"), "%PDF one"); File.WriteAllText(W("two.pdf"), "%PDF two"); Desk.Run(w, "seal", [W("one.pdf")], _ => null, now, TextWriter.Null); var one = Noted(); cli(["seal", W("two.pdf"), "--made-by", "J", "--made-for", "T", "--what", "W", "--home", w.Root]); var two = Noted();
            var lone = new Home(Path.Combine(top, "lone")); Authority.Init(lone, "Lone Company", "IT", 10, 30, now); Department.Request(lone, "Desk", true, now); Department.Install(lone, "Desk", File.ReadAllBytes(Authority.SignRequest(lone, File.ReadAllBytes(Directory.GetFiles(lone.Departments, "*.csr.pem", SearchOption.AllDirectories).Single()), "Desk", 100, now)));
            File.WriteAllText(W("three.pdf"), "%PDF three"); cli(["seal", W("three.pdf"), "--made-by", "J", "--made-for", "T", "--what", "W", "--home", lone.Root]);
            Expect("698 the window and the command line leave their note too, and without a share nothing is written", one == 1 && two == 2 && File.Exists(W("three.sealed.pdf")) && !Directory.Exists(SealNotes.Local(lone)), $"{one} {two}");
            SealNotes.Every = every;
        }

        var built = Path.Combine(top, "built"); Directory.CreateDirectory(built); File.WriteAllText(Path.Combine(built, "sonsetseal.dll"), ""); var dotnet = Path.Combine(top, "dotnet");
        Expect("700 a login item made by a program started as 'dotnet sonsetseal.dll' names both, and an installed program only itself", Boxes.ThisProgram(dotnet, built) is var (e1, f1) && e1 == dotnet && f1.SequenceEqual([Path.Combine(built, "sonsetseal.dll")]) && Boxes.ThisProgram(Path.Combine(top, "sonsetseal"), built) is var (e2, f2) && e2 == Path.Combine(top, "sonsetseal") && f2.Length == 0);
        Boxes.RenewalEvery = keep;
        Expect("699 nothing said in these tests holds a dash", Said.All(s => !Regex.IsMatch(s, "[\u2010-\u2015]|(?<= )-(?= )")), string.Join(" | ", Said.Where(s => Regex.IsMatch(s, "[\u2010-\u2015]|(?<= )-(?= )")).Take(3)));
    }
}
