using System.IO.Compression;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SonsetSeal.Content;

namespace SonsetSeal;

/// <summary>
/// Everything a window needs, in plain words and in one place, so a window only shows what is decided here. It is asked through the command line
/// ("sonsetseal window ..."), one JSON object on each line. No answer, half an answer or an answer about another file never counts as a pass.
/// </summary>
public static class Desk
{
    /// <summary>Where this computer's department lives: its home, its box folders, and whether it is only the practice company.</summary>
    internal sealed record Place(Home Home, string Boxes, bool Practice)
    {
        public string SealBox => Path.Combine(Boxes, "Seal box");
        public string CheckBox => Path.Combine(Boxes, "Check box");
        public bool HasCheckBox => File.Exists(Path.Combine(CheckBox, "settings.json"));
        public bool HasSealBox => File.Exists(Path.Combine(SealBox, "settings.json"));
    }

    private const string PracticeDepartment = "My Department";
    private static string PracticeRoot(Home home) => Path.Combine(home.Root, "practice");
    private static string BoxNote(Home home) => Path.Combine(home.Root, "box-folder.txt");

    /// <summary>Computers set up before 0.5 have no note of their box folder. The usual home goes with the usual box folder, any other home only with its note.</summary>
    private static string UsualHome => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".sonsetseal");

    /// <summary>Setup writes down where it put the boxes, so a window (and a plain "check FILE") finds them again.</summary>
    internal static void RememberBoxes(Home home, string boxes) { Directory.CreateDirectory(home.Root); File.WriteAllText(BoxNote(home), Path.GetFullPath(boxes)); }

    /// <summary>The real setup if there is one, else the practice company, else null. A real one always wins.</summary>
    internal static Place? Find(Home home)
    {
        var folder = File.Exists(BoxNote(home)) ? File.ReadAllText(BoxNote(home)).Trim() : home.Root == UsualHome ? SetupFlow.DefaultBoxFolder() : "";
        if (folder.Length > 0) { var real = new Place(home, folder, false); if (real.HasCheckBox || real.HasSealBox) return real; }
        if (File.Exists(Path.Combine(home.Trust, "ca.pem"))) return new Place(home, folder.Length > 0 ? folder : home.Root, false);
        var practice = PracticeRoot(home);
        return File.Exists(Path.Combine(practice, "practice.txt")) ? new Place(new Home(Path.Combine(practice, "department")), Path.Combine(practice, "boxes"), true) : null;
    }

    /// <summary>Who this computer trusts, the way it was set up, with the company's newest lists and content records fetched first.</summary>
    internal static TrustPolicy Trust(Place at, DateTimeOffset now) =>
        at.HasCheckBox ? Boxes.TrustNow(at.Home, at.CheckBox, now) : TrustPolicy.FromFolder(at.Home.Trust, now, null, at.Home.SeenLists);

    // ------------------------------------------------------------------------------------------------ what the window asks

    public static int Run(Home home, string what, IReadOnlyList<string> files, Func<string, string?> option, DateTimeOffset now, TextWriter o)
    {
        void Say(JsonObject line) { o.WriteLine(line.ToJsonString()); o.Flush(); }
        try
        {
            switch (what)
            {
                case "state": Say(State(home, now)); return 0;
                case "check": return Check(home, files, now, Say);
                case "seal": return Seal(home, files, option, now, Say);
                case "read-line": Say(ReadLine(option("--line") ?? "")); return 0;
                case "join": Join(home, option("--line") ?? "", option("--department"), now); Say(State(home, now)); return 0;
                case "practice": StartPractice(home, now); Say(State(home, now)); return 0;
                case "stop-practice": StopPractice(home); Say(State(home, now)); return 0;
                default: throw new SealException($"I do not know '{Display.Safe(what)}'.");
            }
        }
        catch (Exception e) when (e is SealException or IOException or UnauthorizedAccessException)
        {
            Say(new JsonObject { ["error"] = e is SealException ? Plain(e.Message) : "A file or folder could not be read or written. " + Display.Safe(e.Message) });
            return 2;
        }
    }

    /// <summary>Is this computer set up, as whom, and what can it do right now.</summary>
    internal static JsonObject State(Home home, DateTimeOffset now)
    {
        var s = new JsonObject { ["version"] = CliApp.Version, ["mode"] = "new", ["practice"] = false, ["canCheck"] = false, ["canSeal"] = false };
        if (Find(home) is not { } at) return s;
        s["practice"] = at.Practice;
        var seal = at.HasSealBox ? Boxes.SealSettings(at.SealBox) : null;
        var department = seal?.Department ?? OnlyDepartment(at.Home);
        if (department != null)
        {
            s["department"] = Display.Safe(department); s["madeBy"] = Display.Safe(seal?.MadeBy ?? department); s["madeFor"] = Display.Safe(seal?.MadeFor ?? "");
            if (Department.Exists(at.Home, department) && !Department.HasCertificate(at.Home, department))
            {
                // The box installs the certificate by itself. Looking here as well means nobody waits for its next pass. A share that does not answer is not waited for.
                string? problem = null;
                if (seal?.Share is { } share) Within(4, () => { problem = Department.TryInstallFromShare(at.Home, department, share, seal.Pins ?? [], now).Problem; });
                if (!Department.HasCertificate(at.Home, department))
                {
                    s["mode"] = "waiting"; s["key"] = Department.RequestKeyFingerprint(at.Home, department);
                    if (problem != null) s["note"] = Plain(problem);
                }
            }
            s["canSeal"] = Department.HasCertificate(at.Home, department);
            // The seal box asks for the new certificate by itself. What only a person can do is read the key out to the issuing department.
            if (!at.Practice && Department.CertificateState(at.Home, department, now) is { Due: true } c)
                s["sealNote"] = (now > c.Until ? $"Your certificate ran out on {Time.Day(c.Until)}, so nothing can be sealed until the new one is approved." : $"Your certificate runs out on {Time.Day(c.Until)}. Until then everything works as before.") +
                    (c.Key == null ? " A new one is being asked for." : $" Tell your IT department this key by phone or in person, and they approve the new one:\n{c.Key}");   // on a line of its own, so no part of it is missed
        }
        try
        {
            var trust = at.HasCheckBox ? Boxes.TrustHere(at.Home, at.CheckBox, now) : TrustPolicy.FromFolder(at.Home.Trust, now, null, at.Home.SeenLists);
            s["canCheck"] = true; s["company"] = Display.Safe(trust.Company);
            if (trust.Problem != null) s["note"] = Plain(trust.Problem) + " Until it is renewed, no file can be confirmed.";
            else if (trust.Warning != null) s["note"] = Plain(trust.Warning);
        }
        catch (SealException e) { s["note"] ??= Plain(e.Message); }
        if ((string)s["mode"]! == "new") s["mode"] = (bool)s["canSeal"]! ? "ready" : "check";
        if (at.Practice) s["examples"] = new JsonArray(Examples(home).Where(File.Exists).Select(f => (JsonNode)JsonValue.Create(f)!).ToArray());
        return s;
    }

    /// <summary>One line first with what will be checked, then one line for each file as it is done, then a last line. Exit code 0 only when every file passed.</summary>
    private static int Check(Home home, IReadOnlyList<string> given, DateTimeOffset now, Action<JsonObject> say)
    {
        var at = Find(home) ?? throw new SealException("This computer is not set up yet, so nothing can be checked.");
        var files = Checker.Collect(given).ToList();
        if (files.Count == 0) throw new SealException("There are no files in there to check.");
        var trust = Trust(at, now);
        var store = RecordStore.At(RecordStore.Local(at.Home));
        say(new JsonObject { ["files"] = new JsonArray(files.Select(f => (JsonNode)JsonValue.Create(f)!).ToArray()) });
        var passed = 0;
        foreach (var file in files)
        {
            var r = Checker.Check(file, trust, now);
            var about = store.Count > 0 && r.Status is "NO_SEAL" or "CHANGED" ? ContentMatch.Find(file, store, trust, now) : null;
            if (r.Ok) passed++;
            say(Shown(r, about));
        }
        say(new JsonObject { ["done"] = true, ["summary"] = files.Count == 1 ? "" : passed == files.Count ? $"All {files.Count} verified" : $"{passed} of {files.Count} verified" });
        return passed == files.Count ? 0 : 1;
    }

    /// <summary>One answer the way a person reads it. "ok" and "label" come from the seal alone. What the content says is kept apart and never changes them.</summary>
    internal static JsonObject Shown(CheckResult r, ContentFinding? about)
    {
        static JsonArray Rows(IEnumerable<(string, string)> rows) => new(rows.Select(x => (JsonNode)new JsonArray(JsonValue.Create(x.Item1), JsonValue.Create(Display.Safe(x.Item2)))).ToArray());
        static IEnumerable<(string, string)> Claims(CheckDetails d) => d.Claims.Select(c => (Fields.IsKnown(c.Key) ? c.Key : "Extra: " + Display.Safe(c.Key), c.Value));
        var item = new JsonObject
        {
            ["file"] = r.File, ["name"] = Display.Safe(Path.GetFileName(r.File)), ["status"] = r.Status, ["ok"] = r.Ok,
            ["label"] = Checker.Label(r), ["reason"] = Display.Safe(r.Reason)
        };
        if (r is { Ok: true, Details: { } d })
        {
            item["facts"] = Rows([("Sealed by", Names.Label(d.Signer, d.Organisation)), ("Sealed on", Time.Full(d.SealedAt)), .. Claims(d)]);
            item["more"] = Rows([("Issued by", Names.Label(d.IssuedBy, d.IssuerOrganisation)), ("Authority", d.Authority), ("Certificate", "valid until " + Time.Day(d.CertificateValidUntil)), ("File", r.File)]);
        }
        if (about != null)
        {
            var c = new JsonObject
            {
                ["headline"] = about.Headline, ["explain"] = about.Explain, ["limits"] = about.Limits,
                ["where"] = new JsonArray(about.Where.Select(w => (JsonNode)JsonValue.Create(Display.Safe(w))!).ToArray())
            };
            if (about.Seal is { } s) c["facts"] = Rows([("Original sealed by", Names.Label(s.Signer, s.Organisation)), ("Original sealed on", Time.Full(s.SealedAt)), .. Claims(s)]);
            item["content"] = c;
        }
        return item;
    }

    private static int Seal(Home home, IReadOnlyList<string> files, Func<string, string?> option, DateTimeOffset now, Action<JsonObject> say)
    {
        var at = Find(home) ?? throw new SealException("This computer is not set up yet, so nothing can be sealed.");
        var settings = at.HasSealBox ? Boxes.SealSettings(at.SealBox) : null;
        var department = settings?.Department ?? OnlyDepartment(at.Home) ?? throw new SealException("This computer can check files. Sealing needs a department on it.");
        if (!Department.HasCertificate(at.Home, department)) throw new SealException($"{Display.Safe(department)} is still waiting to be approved by the issuing department.");
        if (files.Count == 0) throw new SealException("Choose a file to seal.");
        var identity = Department.Load(at.Home, department);
        TrustPolicy? trust = null; var failed = 0;
        foreach (var file in files)
        {
            var line = new JsonObject { ["file"] = file, ["name"] = Display.Safe(Path.GetFileName(file)), ["ok"] = false };
            try
            {
                if (Directory.Exists(file)) throw new SealException("This is a folder. Choose the files in it.");
                if (!File.Exists(file)) throw new SealException("This file is not there any more. It may have been moved or renamed.");
                if (Checker.CarriesSeal(file) == true)
                    throw new SealException(Checker.Check(file, trust ??= Trust(at, now), now).Ok ? "This file is already sealed and nothing has changed since. It is ready to send."
                        : "This file already carries a seal, and the seal does not check out. Check the file first, and seal the original instead.");
                string? Given(string name, string? fallback) => string.IsNullOrWhiteSpace(option(name)) ? fallback : option(name)!.Trim();
                var fields = new Dictionary<string, string>
                {
                    ["Made by"] = Given("--made-by", settings?.MadeBy ?? department) ?? "", ["Made for"] = Given("--made-for", settings?.MadeFor) ?? "",
                    ["What it is"] = Given("--what", null) ?? Path.GetFileNameWithoutExtension(file)
                };
                foreach (var (key, value) in new[] { ("Rights", settings?.Rights), ("Contact", settings?.Contact), ("Edits", Given("--edits", settings?.Edits)), ("Reference", settings?.Reference) })
                    if (!string.IsNullOrWhiteSpace(value)) fields[key] = value;
                var output = Sealer.Seal(file, identity, fields, Free(Sealer.DefaultOut(file)));
                line["ok"] = true; line["out"] = output; line["outName"] = Display.Safe(Path.GetFileName(output));
                if (Path.GetFileName(output).StartsWith(Path.GetFileName(file) + ".sealed", StringComparison.Ordinal)) line["note"] = "Saved beside the original, in a ZIP, because a seal would damage this kind of file. Open the ZIP to get the file.";
                if (settings?.Share is { } company) Noted(at.Home, output, identity, company, now);
                // The file is sealed at this point whatever happens to its record, so a problem here is a remark and not a failure.
                if (settings?.Records != false && ContentRecord.Make(output, identity, out var why) is { } record)
                {
                    RecordStore.Keep(at.Home, record, settings?.Share != null);
                    if (settings?.Share is { } share) RecordStore.Send(at.Home, share, TimeSpan.Zero);
                }
            }
            catch (Exception e) when (e is SealException or IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
            {
                if ((bool)line["ok"]! == false) { failed++; line["error"] = e is SealException ? Plain(e.Message) : "This file could not be read or its sealed copy could not be written. " + Display.Safe(e.Message); }
                else line["note"] = "The sealed file is fine. Its content record could not be kept: " + Display.Safe(e.Message);
            }
            say(line);
        }
        say(new JsonObject { ["done"] = true });
        return failed == 0 ? 0 : 1;
    }

    /// <summary>Tells the authority about a seal. The file is sealed and good without it, so a problem here is not the person's: the Seal box brings a note that is still waiting.</summary>
    internal static void Noted(Home home, string sealedFile, SigningIdentity identity, string share, DateTimeOffset now)
    {
        try { SealNotes.Add(home, sealedFile, identity, now); SealNotes.Send(home, share, TimeSpan.Zero); }
        catch (Exception e) when (e is SealException or IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException or System.Text.Json.JsonException) { }
    }

    /// <summary>The first name that is not taken: "Lease.sealed.docx", then "Lease.sealed 2.docx". Nothing is ever replaced.</summary>
    private static string Free(string path)
    {
        for (var n = 1; ; n++)
        {
            var tryThis = n == 1 ? path : Path.Combine(Path.GetDirectoryName(path)!, $"{Path.GetFileNameWithoutExtension(path)} {n}{Path.GetExtension(path)}");
            if (!Path.Exists(tryThis)) return tryThis;
        }
    }

    // ------------------------------------------------------------------------------------------------ joining a company

    /// <summary>
    /// Splits the setup line the issuing department sent. Mail and chat programs turn two dashes into one long one and straight quotes into curly ones,
    /// so those are put back first.
    /// </summary>
    internal static string[] SplitLine(string line)
    {
        line = Regex.Replace(line, "[\u201C\u201D\u201E]", "\"");
        line = Regex.Replace(line, "(^|\\s)[\u2013\u2014](?=[a-z])", "$1--");
        var words = new List<string>(); var word = new StringBuilder(); var inQuotes = false; var any = false;
        foreach (var c in line)
        {
            if (c == '"') { inQuotes = !inQuotes; any = true; }
            else if (!inQuotes && char.IsWhiteSpace(c)) { if (any || word.Length > 0) words.Add(word.ToString()); word.Clear(); any = false; }
            else word.Append(c);
        }
        if (inQuotes) throw new SealException("The line looks cut off: a quote mark is missing. Copy the whole line and paste it again.");
        if (any || word.Length > 0) words.Add(word.ToString());
        var start = words.FindIndex(w => w == "setup");
        if (start < 0) throw new SealException("This is not a setup line. It starts with \"sonsetseal setup\", and your IT department has it.");
        return words.Skip(start + 1).ToArray();
    }

    private static JsonObject ReadLine(string line)
    {
        var o = CliApp.SetupOptions(SplitLine(line));
        return new JsonObject { ["share"] = Display.Safe(o.Share), ["department"] = o.Department == "NAME" ? "" : Display.Safe(o.Department), ["authority"] = Crypto.GroupedFingerprint(Pin(o)), ["downloads"] = !o.NoDownloads, ["autostart"] = !o.NoAutostart, ["reachable"] = Reachable(o.Share) };
    }

    /// <summary>
    /// An app opened straight from Downloads runs from wherever it happens to be, or from a hidden copy macOS makes of it. A login item that points there
    /// stops working without a word, and with it all checking. So an app joins a company only from an Applications folder.
    /// </summary>
    internal static bool StaysPut(string program, string userFolder) => !program.Contains(".app/Contents/", StringComparison.Ordinal)
        || program.StartsWith("/Applications/", StringComparison.Ordinal) || program.StartsWith(userFolder.TrimEnd('/') + "/Applications/", StringComparison.Ordinal);

    private static string Pin(SetupFlow.Options o)
    {
        // A window never trusts whichever authority the share happens to show: without the fingerprint, anyone who can write there could pose as the company.
        if (o.TrustOnFirstUse || o.PinRoots is not { Count: > 0 }) throw new SealException("The line has no authority fingerprint in it, so this computer could not tell your company from someone posing as it. Ask your IT department for the whole line.");
        return TrustPolicy.NormalizePins(o.PinRoots).First();
    }

    private static void Join(Home home, string line, string? department, DateTimeOffset now)
    {
        var o = CliApp.SetupOptions(SplitLine(line)); Pin(o);
        var name = string.IsNullOrWhiteSpace(department) ? o.Department : department.Trim();
        if (name == "NAME") throw new SealException("Type the name of your department.");
        if (!o.NoAutostart && !StaysPut(Environment.ProcessPath ?? "", Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)))
            throw new SealException("Move File Seal to your Applications folder first, then open it from there and paste the line again. The two folders it sets up start this program at every sign in, so it has to stay in one place.");
        SetupFlow.Run(home, o with { Department = name, MadeBy = o.MadeBy }, now);
    }

    // ------------------------------------------------------------------------------------------------ the practice company

    /// <summary>
    /// A whole company that exists only in this folder on this computer, so a person can see how sealing and checking work before anything is set up.
    /// Its key is a file in this folder, it starts nothing at login, watches nothing, and no other computer trusts it.
    /// </summary>
    private static void StartPractice(Home home, DateTimeOffset now)
    {
        if (Find(home) is { Practice: false }) throw new SealException("This computer is already set up with a company, so there is nothing to practise.");
        StopPractice(home);
        var root = PracticeRoot(home); Files.MakeSecretDir(root);
        File.WriteAllText(Path.Combine(root, "practice.txt"), "The practice company of File Seal. Nothing here is real. End the practice in the program to remove this folder.\n");
        var it = new Home(Path.Combine(root, "issuer")); var mine = new Home(Path.Combine(root, "department")); var share = Path.Combine(root, "share");
        Authority.Init(it, "Practice Company", "Issuing Department", 20, 3650, now);
        Directory.CreateDirectory(share); Authority.ShareSetup(it, share);
        string pin; using (var ca = System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPem(File.ReadAllText(it.CaPem))) pin = Crypto.Sha256Hex(ca);
        SetupFlow.Run(mine, new SetupFlow.Options
        {
            Share = share, Department = PracticeDepartment, MadeFor = "My team", BoxFolder = Path.Combine(root, "boxes"), PinRoots = [pin],
            KeyFile = true, NoAutostart = true, NoStart = true, NoDownloads = true, Notify = "off"
        }, now);
        Authority.Approve(it, PracticeDepartment, Department.RequestKeyFingerprint(mine, PracticeDepartment), Authority.MaxDays, now);
        if (Department.TryInstallFromShare(mine, PracticeDepartment, share, [pin]) is { Installed: false } failed) throw new SealException("The practice company could not be made. " + failed.Problem);
        MakeExamples(home, mine, share, now);
    }

    private static void StopPractice(Home home)
    {
        // Only the folder this program made, known by the note in it.
        var root = PracticeRoot(home);
        if (File.Exists(Path.Combine(root, "practice.txt")) && !Files.IsLink(root)) Directory.Delete(root, recursive: true);
    }

    private static string[] Examples(Home home) =>
        new[] { "Lease summary.sealed.docx", "Lease summary, rent changed.docx", "Lease summary, saved again.docx" }.Select(n => Path.Combine(PracticeRoot(home), "examples", n)).ToArray();

    /// <summary>The same short lease three ways: sealed, sealed and then changed by someone, and saved again by a program that dropped the seal.</summary>
    private static void MakeExamples(Home home, Home mine, string share, DateTimeOffset now)
    {
        var files = Examples(home); Directory.CreateDirectory(Path.GetDirectoryName(files[0])!);
        static string[] Words(string rent) =>
        [
            "Lease summary", $"The rent for 12 Example Street is ${rent} a month, due on the first day of each month.",
            "The lease starts on March 1, 2027 and runs for twelve months.", "Heat and water are included. Electricity is paid by the tenant.",
            "One parking space behind the building comes with the unit.", "This lease was made up for practice."
        ];
        var plain = Path.Combine(Path.GetDirectoryName(files[0])!, "Lease summary.docx"); File.WriteAllBytes(plain, WordFile(Words("2,400"), "Practice Company"));
        var identity = Department.Load(mine, PracticeDepartment);
        Sealer.Seal(plain, identity, new Dictionary<string, string> { ["Made by"] = PracticeDepartment, ["Made for"] = "My team", ["What it is"] = "Lease summary, 12 Example Street" }, files[0], sealedAt: now);
        if (ContentRecord.Make(files[0], identity, out _) is { } record) { RecordStore.Keep(mine, record, true); RecordStore.Send(mine, share, TimeSpan.Zero); }
        var seal = File.ReadAllBytes(files[0]).AsSpan((int)new FileInfo(plain).Length);
        File.WriteAllBytes(files[1], [.. WordFile(Words("2,900"), "Practice Company"), .. seal]);
        File.WriteAllBytes(files[2], WordFile(Words("2,400"), "Another program"));
    }

    /// <summary>A small, real Word file.</summary>
    private static byte[] WordFile(string[] paragraphs, string program)
    {
        const string head = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>";
        var body = string.Concat(paragraphs.Select((p, i) => $"<w:p><w:r><w:rPr>{(i == 0 ? "<w:b/><w:sz w:val=\"36\"/>" : "<w:sz w:val=\"24\"/>")}</w:rPr><w:t xml:space=\"preserve\">{System.Security.SecurityElement.Escape(p)}</w:t></w:r></w:p>"));
        using var bytes = new MemoryStream();
        using (var zip = new ZipArchive(bytes, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var (name, text) in new[]
            {
                ("[Content_Types].xml", head + "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/><Override PartName=\"/docProps/app.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.extended-properties+xml\"/></Types>"),
                ("_rels/.rels", head + "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/><Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties\" Target=\"docProps/app.xml\"/></Relationships>"),
                ("word/document.xml", head + $"<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body>{body}<w:sectPr><w:pgSz w:w=\"12240\" w:h=\"15840\"/><w:pgMar w:top=\"1440\" w:right=\"1440\" w:bottom=\"1440\" w:left=\"1440\" w:header=\"720\" w:footer=\"720\" w:gutter=\"0\"/></w:sectPr></w:body></w:document>"),
                ("docProps/app.xml", head + $"<Properties xmlns=\"http://schemas.openxmlformats.org/officeDocument/2006/extended-properties\"><Application>{program}</Application></Properties>")
            })
                using (var w = new StreamWriter(zip.CreateEntry(name).Open(), new UTF8Encoding(false))) w.Write(text);
        return bytes.ToArray();
    }

    // ------------------------------------------------------------------------------------------------ small helpers

    private static string? OnlyDepartment(Home home)
    {
        if (!Directory.Exists(home.Departments) || Directory.GetDirectories(home.Departments) is not { Length: 1 } one) return null;
        try { return (JsonNode.Parse(File.ReadAllText(Path.Combine(one[0], "identity.json"))) as JsonObject)?["name"]?.GetValue<string>(); }
        catch (Exception e) when (e is IOException or System.Text.Json.JsonException or InvalidOperationException) { return null; }
    }

    private static bool Reachable(string folder) { var there = false; Within(4, () => there = Directory.Exists(folder)); return there; }
    private static void Within(int seconds, Action work) { try { Task.Run(work).Wait(TimeSpan.FromSeconds(seconds)); } catch (AggregateException) { } }

    /// <summary>The program's messages were written for the command line. In a window nobody types commands, so the few that name one say what to do instead.</summary>
    internal static string Plain(string message) => Display.Safe(message)
        .Replace("Run setup again with --pin-root.", "Ask your IT department for the setup line and use it again.").Replace("Run setup again with --pin-root", "Ask your IT department for the setup line and use it again")
        .Replace(", then run this again", ", then try again");
}
