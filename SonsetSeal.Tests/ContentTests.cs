// Tests for the content records: recognising a copy that lost its seal, and refusing to be fooled about it. All files are made here, none are real.
using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using SonsetSeal;
using SonsetSeal.Content;

internal static class ContentTests
{
    public static readonly List<ContentFinding> Seen = [];

    // ------------------------------------------------------------------------------------------ making documents
    private const string W = "xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"";
    private static string X(string s) => System.Security.SecurityElement.Escape(s);
    private static string P(string t, string run = "") => $"<w:p><w:r>{run}<w:t xml:space=\"preserve\">{X(t)}</w:t></w:r></w:p>";

    public static void Zip(string path, IEnumerable<(string Name, string Text)> parts, CompressionLevel level = CompressionLevel.Optimal)
    {
        using var z = new ZipArchive(File.Create(path), ZipArchiveMode.Create);
        foreach (var (name, text) in parts) { using var s = new StreamWriter(z.CreateEntry(name, level).Open(), new UTF8Encoding(false)); s.Write(text); }
    }

    public static string Docx(string path, IEnumerable<string> paras, string? header = "Example Property Group", string? comment = null, string? bodyXml = null, bool resave = false)
    {
        var parts = new List<(string, string)>
        {
            ("[Content_Types].xml", "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"/>"),
            // Another program writes the same words with other marks around them: ids, a split into several runs, another order of parts.
            ("word/document.xml", $"<?xml version=\"1.0\" encoding=\"UTF-8\"?><w:document {W}><w:body>{bodyXml ?? string.Concat(paras.Select(p => resave && p.Length > 8 ? $"<w:p w:rsidR=\"00A1\"><w:r><w:t xml:space=\"preserve\">{X(p[..5])}</w:t></w:r><w:r><w:t xml:space=\"preserve\">{X(p[5..])}</w:t></w:r></w:p>" : P(p)))}</w:body></w:document>")
        };
        if (header != null) parts.Add(("word/header1.xml", $"<w:hdr {W}>{P(header)}</w:hdr>"));
        if (comment != null) parts.Add(("word/comments.xml", $"<w:comments {W}><w:comment>{P(comment)}</w:comment></w:comments>"));
        if (resave) parts.Reverse();
        Zip(path, parts, resave ? CompressionLevel.NoCompression : CompressionLevel.Optimal);
        return path;
    }

    public static string Xlsx(string path, string formula = "SUM(A1:A2)", string value = "300", string? hidden = null)
    {
        const string s = "xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"";
        Zip(path, [
            ("xl/workbook.xml", $"<workbook {s}><sheets><sheet name=\"Rent\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>"),
            ("xl/_rels/workbook.xml.rels", "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"x/worksheet\" Target=\"worksheets/sheet1.xml\"/></Relationships>"),
            ("xl/worksheets/sheet1.xml", $"<worksheet {s}><sheetData><row r=\"1\"><c r=\"A1\"><v>100</v></c><c r=\"B1\" t=\"inlineStr\"><is><t>Unit one, monthly rent</t></is></c></row><row r=\"2\"{(hidden == null ? "" : " hidden=\"1\"")}><c r=\"A2\"><v>200</v></c><c r=\"B2\" t=\"inlineStr\"><is><t>Unit two, monthly rent</t></is></c></row><row r=\"3\"><c r=\"A3\"><f>{formula}</f><v>{value}</v></c><c r=\"B3\" t=\"inlineStr\"><is><t>Total for the month of June, both units together</t></is></c></row></sheetData></worksheet>")]);
        return path;
    }

    public static readonly string[] Lease =
    [
        "Lease summary for 12 Example Street, prepared for the leasing team.",
        "The tenant agrees to pay a monthly rent of 2,400 dollars, due on the first day of each month.",
        "The term is twelve months, starting on the first of June and ending on the last day of May.",
        "Parking space number 14 is included. A second space may be rented when one is free.",
        "The tenant may keep one cat. Dogs are not allowed in this building.",
        "Résumé of repairs: the kitchen tap was replaced and the café style door was painted.",
        "Questions go to the leasing office on the ground floor, open from nine to five on weekdays."
    ];
    private static string[] With(int i, string text) { var c = (string[])Lease.Clone(); c[i] = text; return c; }

    // ------------------------------------------------------------------------------------------ the tests
    public static void Run(Action<string, bool, string> expect, string tempRoot, DateTimeOffset now, Func<string, string, string, int, Home> company, Func<Home, string, int, SigningIdentity> department, Func<string[], (int Code, string Out, string Err)> cli)
    {
        void Expect(string name, bool ok, string detail = "") => expect(name, ok, detail);
        var root = Path.Combine(tempRoot, "content"); var files = Path.Combine(root, "files"); Directory.CreateDirectory(files);
        string F(string n) => Path.Combine(files, n);
        var it = company("content-it", "Example Property Group", "IT Department", 30);
        var share = Path.Combine(root, "share"); Directory.CreateDirectory(share);
        Authority.ShareSetup(it, share);
        var pin = Crypto.Sha256Hex(System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPem(File.ReadAllText(it.CaPem)));
        var marketing = department(it, "Marketing Department", 365);
        TrustPolicy Trust(DateTimeOffset? at = null) => TrustPolicy.FromFolder(it.Trust, at ?? now);
        Dictionary<string, string> Fields(string what) => new() { ["Made by"] = "J. Smith", ["Made for"] = "Leasing team", ["What it is"] = what };

        // ---- one record store for each question, so tests cannot help each other
        int n = 0;
        RecordStore Store(params byte[][] records) { var f = Path.Combine(root, "store" + n++); Directory.CreateDirectory(f); foreach (var r in records) RecordStore.Save(f, r); return RecordStore.At(f); }
        byte[] Record(string file, SigningIdentity id, string what = "Lease summary, 12 Example St", DateTimeOffset? at = null)
        {
            var sealedFile = Sealer.Seal(file, id, Fields(what), Path.Combine(files, "s" + n++ + Path.GetExtension(file)), sealedAt: at);
            return ContentRecord.Make(sealedFile, id, out var why) ?? throw new InvalidOperationException("no record: " + why);
        }
        ContentFinding Find(string file, RecordStore store, TrustPolicy? trust = null, DateTimeOffset? at = null) { var f = ContentMatch.Find(file, store, trust ?? Trust(at), at ?? now); Seen.Add(f); return f; }
        void Is(string name, string code, ContentFinding f, params string[] says) { var text = ContentMatch.Render(f); Expect(name, f.Code == code && says.All(text.Contains), $"wanted {code}, got {f.Code}: {text.Replace('\n', '|')}"); }

        // ================================================================ documents
        var lease = Docx(F("lease.docx"), Lease);
        var leaseRecord = Record(lease, marketing); var known = Store(leaseRecord);
        Is("200 a Word document saved again by another program is recognised", "MATCH", Find(Docx(F("resaved.docx"), Lease, resave: true), known), "The words match a sealed document.", "Marketing Department", "This is not a verification.");
        Is("201 one changed amount is reported with its paragraph and the seal's details are not shown beside it", "DIFFERENT", Find(Docx(F("amount.docx"), With(1, Lease[1].Replace("2,400", "2,900"))), known), "paragraph 2 changed");
        Expect("201b a different document never carries the seal's details", Seen[^1].Seal == null);
        Is("202 a paragraph added at the end is found", "DIFFERENT", Find(Docx(F("added.docx"), [.. Lease, "The tenant also pays for water."]), known), "paragraph 8 added");
        Is("202b a paragraph taken out is found", "DIFFERENT", Find(Docx(F("cut.docx"), Lease.Where((_, i) => i != 4)), known), "missing before paragraph 5");
        Is("203 a missing header is said, not hidden", "LOSS", Find(Docx(F("nohead.docx"), Lease, header: null), known), "the header");
        Is("204 an added comment is said, not hidden", "CHANGED", Find(Docx(F("comment.docx"), Lease, comment: "Approved by the owner"), known), "the comments");
        Is("205 an accent stored the other way is still the same word", "MATCH", Find(Docx(F("accent.docx"), Lease.Select(p => p.Normalize() is var s ? s.Replace("é", "e\u0301") : p)), known));
        Expect("205b (that test really used two different spellings)", File.ReadAllBytes(F("accent.docx")).Length != File.ReadAllBytes(lease).Length);
        Is("206 an invisible character in an amount is not called a match", "DIFFERENT", Find(Docx(F("zero.docx"), With(1, Lease[1].Replace("2,400", "2,4\u200B00"))), known), "invisible");
        Is("207 a look alike letter is not called a match", "DIFFERENT", Find(Docx(F("cyr.docx"), With(4, Lease[4].Replace("cat", "c\u0430t"))), known));
        var white = string.Concat(Lease.Select((p, i) => P(p, i == 1 ? "<w:rPr><w:color w:val=\"FFFFFF\"/></w:rPr>" : "")));
        Is("208 words turned white on white are not called a match", "CHANGED", Find(Docx(F("white.docx"), [], bodyXml: white), known), "hidden or unreadable text");
        Is("209 an unrelated document is unknown", "NONE", Find(Docx(F("else.docx"), ["Minutes of the garden club.", "Tomatoes did well this year and the roses did not.", "The next meeting is in the hall on Tuesday at seven."], header: null), known));
        Is("210 the same words in a plain text file point to the Word document and say it is another kind of file", "CROSS", Find(Txt(F("lease.txt"), string.Join("\r\n", [.. Lease])), Store(Record(Docx(F("lease2.docx"), Lease, header: null), marketing))), "another kind of file");
        Is("211 the same words sealed twice for different purposes are tied to neither", "SEVERAL", Find(lease, Store(leaseRecord, Record(lease, marketing, "Draft, not agreed"))), "2 different seals");
        var twins = Store(Record(Docx(F("t1.docx"), With(1, Lease[1].Replace("2,400", "2,100"))), marketing), Record(Docx(F("t2.docx"), With(1, Lease[1].Replace("2,400", "2,200"))), marketing));
        Is("212 a third version of a template is not pinned on one of the two sealed ones", "UNSURE", Find(lease, twins));
        Is("213 text files: other line ends make no difference", "MATCH", Find(Txt(F("b.txt"), string.Join("\r\n", Lease)), Store(Record(Txt(F("a.txt"), string.Join("\n", Lease)), marketing))));
        var spelled = Lease.Select((p, i) => i == 1 ? string.Join(' ', p.Where(c => c != ' ')) : p).ToArray();
        Is("213d a copy with a paragraph spelled out letter by letter is still tied to its original, as a different text", "DIFFERENT", Find(Docx(F("spelled.docx"), spelled), known), "paragraph 2 changed");
        File.WriteAllText(F("lease.html"), "<html><body>" + string.Concat(Lease.Select(p => $"<p>{p}</p>")) + "</body></html>");
        Is("213e a web page is not compared, because its marks would count as words", "CANNOT_COMPARE", Find(F("lease.html"), known), "cannot be compared");
        Is("213b a sealed file with its seal cut off is recognised", "MATCH", Find(CutSeal(Sealer.Seal(lease, marketing, Fields("Lease"), F("whole.docx")), F("cutseal.docx")), known));
        Is("213c a file that still carries a seal is compared without the seal block", "MATCH", Find(F("whole.docx"), known));

        var sheet = Xlsx(F("rent.xlsx")); var sheets = Store(Record(sheet, marketing, "Rent for June"));
        Is("214 an Excel file saved again is recognised", "MATCH", Find(Xlsx(F("rent2.xlsx")), sheets));
        Is("215 a changed formula with the same result is found", "DIFFERENT", Find(Xlsx(F("rent3.xlsx"), formula: "A1+200"), sheets), "Sheet Rent: paragraph 3 changed");
        Is("216 a hidden row is said", "CHANGED", Find(Xlsx(F("rent4.xlsx"), hidden: "yes"), sheets), "hidden rows");
        Is("217 a changed cell is found", "DIFFERENT", Find(Xlsx(F("rent5.xlsx"), value: "900"), sheets), "Sheet Rent");

        // ================================================================ who signed the record
        Is("220 a record altered after signing confirms nothing", "BROKEN", Find(lease, Store(Alter(leaseRecord, o => o["signed"]!["claims"]!["What it is"] = "Something else"))), "Nothing is confirmed");
        Is("221 a record whose picture of the text was swapped confirms nothing", "BROKEN", Find(lease, Store(Alter(Record(F("else.docx"), marketing), o => o["signed"]!["doc"] = JsonNode.Parse(leaseRecord)!["signed"]!["doc"]!.DeepClone()))));
        var stranger = department(company("content-stranger", "Example Property Group", "IT Department", 30), "Marketing Department", 365);
        Is("222 a stranger's authority with the same names confirms nothing", "SIGNER", Find(lease, Store(Record(lease, stranger))), "cannot be trusted");
        Is("223 a genuine record beside a stranger's still answers", "MATCH", Find(lease, Store(leaseRecord, Record(lease, stranger, "Trap"))), "Lease summary, 12 Example St");
        Expect("223b and the stranger's words are not shown", !ContentMatch.Render(Seen[^1]).Contains("Trap"));
        var temp = department(it, "Temp Department", 365); var tempRecord = Record(lease, temp);
        Authority.Revoke(it, "Temp Department", null, "left the company", 30, now);
        Is("224 a withdrawn department's record confirms nothing, and says why", "SIGNER", Find(lease, Store(tempRecord)), "left the company");
        Is("225 when the company's list ran out nothing is confirmed", "SIGNER", Find(lease, known, at: now.AddDays(40)), "cannot be confirmed right now");
        Expect("226 a record dated in the future is refused", ContentRecord.Verify(leaseRecord, Trust(), now.AddDays(-2)).Status == "NOT_TRUSTED");
        var dup = Encoding.UTF8.GetString(leaseRecord).Replace("\"v\":1,", "\"v\":1,\"v\":1,");
        Expect("227 a record that names something twice is refused", ContentRecord.Verify(Encoding.UTF8.GetBytes(dup), Trust(), now).Status == "DAMAGED");
        Expect("228 garbage is refused quietly", ContentRecord.Verify(RandomNumberGenerator.GetBytes(500), Trust(), now).Status == "DAMAGED" && ContentRecord.Verify([], Trust(), now).Status == "DAMAGED");

        // ---- a record can never be used as a seal, nor a seal as a record
        var fake = F("fake.docx"); File.WriteAllBytes(fake, [.. File.ReadAllBytes(lease), .. SealFormat.BuildTrailer(leaseRecord)]);
        Expect("230 a record put on a file as its seal never passes", Checker.Check(fake, Trust(), now) is { Ok: false });
        var asSeal = (JsonObject)JsonNode.Parse(leaseRecord)!; asSeal["signed"]!["v"] = 2;
        File.WriteAllBytes(fake, [.. File.ReadAllBytes(lease), .. SealFormat.BuildTrailer(Encoding.ASCII.GetBytes(asSeal.ToJsonString()))]);
        Expect("230b not even when it is dressed up as a version 2 seal", Checker.Check(fake, Trust(), now) is { Ok: false });
        var plain = JsonNode.Parse(leaseRecord)!; plain["signature"] = Convert.ToBase64String(marketing.Sign(Canonical.Bytes(plain["signed"]!)));
        Expect("231 a signature made the way seals are signed is not accepted on a record", ContentRecord.Verify(Encoding.ASCII.GetBytes(plain.ToJsonString()), Trust(), now).Status == "SEAL_BROKEN");
        Expect("232 a seal is not a record", ContentRecord.Verify(SealFormat.ReadTrailer(F("whole.docx"))!.Payload, Trust(), now).Status == "DAMAGED");
        var other = department(it, "Other Department", 365);
        Expect("233 a department cannot make a record for another department's file", Throws(() => ContentRecord.Make(F("whole.docx"), other, out _)));
        var bent = File.ReadAllBytes(F("whole.docx")); var trailer = SealFormat.ReadTrailer(F("whole.docx"))!;
        File.WriteAllBytes(F("bent.docx"), [.. File.ReadAllBytes(F("else.docx")), .. bent[(int)trailer.BodyLength..]]);
        Expect("234 no record is made for a file that does not fit its seal", Throws(() => ContentRecord.Make(F("bent.docx"), marketing, out _)));

        // ================================================================ files made to break the reader
        void Hostile(string name, string file) { var clock = Stopwatch.StartNew(); var f = Find(file, known); Expect(name, f.Code == "CANNOT_COMPARE" && clock.Elapsed < TimeSpan.FromSeconds(10), $"{f.Code} after {clock.Elapsed.TotalSeconds:0.0}s: {f.Explain}"); }
        Hostile("240 a zip bomb is given up on", Bomb(F("bomb.docx")));
        Hostile("241 a file nested 100,000 deep is given up on", Docx(F("deep.docx"), [], bodyXml: string.Concat(Enumerable.Repeat("<w:p>", 100_000)) + string.Concat(Enumerable.Repeat("</w:p>", 100_000))));
        Zip(F("dtd.docx"), [("word/document.xml", $"<!DOCTYPE x [<!ENTITY a SYSTEM \"file:///etc/passwd\">]><w:document {W}><w:body>{P("hello")}</w:body></w:document>")]);
        Hostile("242 a file that asks to read another file is refused", F("dtd.docx"));
        Zip(F("twice.docx"), [("word/document.xml", $"<w:document {W}><w:body>{string.Concat(Lease.Select(p => P(p)))}</w:body></w:document>"), ("word/document.xml", $"<w:document {W}><w:body>{P("other")}</w:body></w:document>")]);
        Hostile("243 a file with two main parts is refused, since programs may show different ones", F("twice.docx"));
        Zip(F("many.docx"), Enumerable.Range(0, 21_000).Select(i => ("p" + i, "")));
        Hostile("244 a file with too many parts is refused", F("many.docx"));
        File.WriteAllBytes(F("cutoff.docx"), File.ReadAllBytes(lease)[..^200]);
        Hostile("245 half a file cannot be compared", F("cutoff.docx"));
        File.WriteAllBytes(F("noise.docx"), [.. "PK"u8, .. RandomNumberGenerator.GetBytes(5000)]);
        Hostile("246 noise cannot be compared", F("noise.docx"));
        File.WriteAllBytes(F("latin.txt"), [0xE9, 0x20, 0x41, 0xFF, 0xC0]);
        Hostile("247 text in an unknown form cannot be compared", F("latin.txt"));
        Hostile("248 a kind of file with no words cannot be compared", Bytes(F("x.bin")));
        Hostile("249 a chain of ten thousand styles cannot stall it", Styles(F("styles.docx")));
        var (self, wait) = (ContentReader.Self, ContentReader.HelperTimeout);
        if (!OperatingSystem.IsWindows())
        {
            ContentReader.HelperTimeout = TimeSpan.FromSeconds(-4);   // the document process gets five seconds more than this
            File.WriteAllText(F("hang.sh"), "sleep 600\n"); ContentReader.Self = ("/bin/sh", [F("hang.sh")]);
            Hostile("250 a reader that hangs is stopped", lease);
            Expect("250b and it said so", Seen[^1].Explain.Contains("too long"), Seen[^1].Explain);
            ContentReader.HelperTimeout = wait;
            File.WriteAllText(F("crash.sh"), "kill -SEGV $$\n"); ContentReader.Self = ("/bin/sh", [F("crash.sh")]);
            Hostile("251 a reader that crashes hurts nothing", lease);
            File.WriteAllText(F("flood.sh"), "yes 0123456789012345678901234567890123456789\n"); ContentReader.Self = ("/bin/sh", [F("flood.sh")]);
            Hostile("252 a reader that never stops talking is stopped", lease);
            ContentReader.Self = self;
        }

        // ================================================================ the boxes
        var home = new Home(Path.Combine(root, "dept-home")); var box = Path.Combine(root, "boxes");
        var seal = Path.Combine(box, "Seal box"); var check = Path.Combine(box, "Check box"); var downloads = Path.Combine(root, "dl"); Directory.CreateDirectory(downloads);
        var ran = cli(["setup", "--share", share, "--department", "Leasing Department", "--made-for", "Tenants", "--box-folder", box, "--home", home.Root, "--key-file", "--no-autostart", "--no-downloads", "--also-watch", downloads, "--pin-root", pin]);
        Authority.Approve(it, "Leasing Department", Department.RequestKeyFingerprint(home, "Leasing Department"), 365, now);
        Boxes.BoxReport SealPass() => Boxes.RunSealBoxOnce(home, seal, Time.Now().AddSeconds(2), TimeSpan.Zero);
        void Drop(string file, string into, string name) => File.Copy(file, Path.Combine(into, name));
        string[] Records(string folder) => Directory.Exists(folder) ? Directory.GetFiles(folder, "*.record") : [];
        Drop(lease, Path.Combine(seal, "Drop here"), "Lease 12.docx");
        var sealedPass = SealPass();
        Expect("260 the Seal box seals a file and its record reaches the share", ran.Code == 0 && sealedPass.Handled == 1 && Records(RecordStore.Shared(share)).Length == 1 && Records(RecordStore.Outbox(home)).Length == 0, ran.Err + string.Join("|", sealedPass.Notes!.Select(x => x.Text)));
        var record = Records(RecordStore.Shared(share)).Single(); var readable = File.ReadAllText(record);
        Expect("260b the record holds none of the document's words", !readable.Contains("monthly") && !readable.Contains("Parking") && !readable.Contains("2,400"));
        // another computer: only the share connects it to the first
        var home2 = new Home(Path.Combine(root, "other-home")); var check2 = Path.Combine(root, "Check box 2");
        Boxes.SetupCheckBox(check2, null, [pin], share, [downloads]);
        Drop(F("resaved.docx"), Path.Combine(check2, "Incoming"), "Lease from chat.docx");
        var pass = Boxes.RunCheckBoxOnce(home2, check2, Time.Now().AddSeconds(2), TimeSpan.Zero);
        var note = Path.Combine(check2, "Rejected", "Lease from chat.docx.why.txt"); var why = File.Exists(note) ? File.ReadAllText(note) : "(no note)";
        Expect("261 on another computer the saved again copy is recognised in the note", why.Contains("The words match a sealed document.") && why.Contains("Leasing Department"), why);
        Expect("261b and it still lands in Rejected, never in Verified", pass is { Problems: 1, Handled: 0 } && Directory.GetFiles(Path.Combine(check2, "Verified")).Length == 0 && why.StartsWith("Do not open this file. This file carries no seal."));
        Expect("261c the message on the screen says both things", pass.Notes!.Single().Text.Contains("carries no seal") && pass.Notes!.Single().Text.Contains("The words match") && pass.Notes!.Single().Alert);
        var changed = File.ReadAllBytes(Directory.GetFiles(Path.Combine(seal, "Sealed")).Single()); var body = (int)SealFormat.ReadTrailer(Directory.GetFiles(Path.Combine(seal, "Sealed")).Single())!.BodyLength;
        File.WriteAllBytes(Path.Combine(check2, "Incoming", "Edited.docx"), [.. File.ReadAllBytes(F("amount.docx")), .. changed[body..]]);
        Boxes.RunCheckBoxOnce(home2, check2, Time.Now().AddSeconds(2), TimeSpan.Zero);
        note = Path.Combine(check2, "Rejected", "Edited.docx.why.txt"); why = File.Exists(note) ? File.ReadAllText(note) : "(no note)";
        Expect("262 a file changed after sealing gets the place of the change in its note", why.Contains("was changed after it was sealed") && why.Contains("paragraph 2 changed"), why);
        Drop(F("resaved.docx"), downloads, "Lease from mail.docx");
        var before = File.ReadAllText(Path.Combine(check2, "log.txt")).Length; Boxes.RunCheckBoxOnce(home2, check2, Time.Now().AddSeconds(2), TimeSpan.Zero);
        Expect("263 a file with no seal in Downloads is left alone and not looked up", File.Exists(Path.Combine(downloads, "Lease from mail.docx")) && File.ReadAllText(Path.Combine(check2, "log.txt")).Length == before);

        // ---- junk in the share
        File.WriteAllBytes(Path.Combine(RecordStore.Shared(share), new string('a', 64) + ".record"), leaseRecord);
        RecordStore.Save(RecordStore.Shared(share), Record(lease, stranger, "Trap")); File.WriteAllText(Path.Combine(RecordStore.Shared(share), "notes.txt"), "hello");
        RecordStore.Save(RecordStore.Shared(share), RandomNumberGenerator.GetBytes(300));
        var had = Records(RecordStore.Local(home2)).Length; RecordStore.Fetch(home2, share, Trust(), now, TimeSpan.Zero);
        Expect("264 a stranger's record, a misnamed one and junk in the share are not taken in", had == 1 && Records(RecordStore.Local(home2)).Length == 1, $"{had} then {Records(RecordStore.Local(home2)).Length}");

        // ---- the share goes away and comes back
        Directory.Move(share, share + " away"); Drop(F("else.docx"), Path.Combine(seal, "Drop here"), "Minutes.docx");
        var offline = SealPass();
        Expect("265 with the share away files are still sealed and the record waits here", offline.Handled == 1 && Records(RecordStore.Outbox(home)).Length == 1 && Records(RecordStore.Local(home)).Length == 2);
        Directory.Move(share + " away", share); RecordStore.Send(home, share, TimeSpan.Zero);
        Expect("265b and it goes out when the share is back", Records(RecordStore.Outbox(home)).Length == 0 && Records(RecordStore.Shared(share)).Length == 5);
        File.Delete(record); RecordStore.Send(home, share, TimeSpan.Zero);
        Expect("265c a record taken out of the share is not put back", !File.Exists(record));

        // ---- a file that is already sealed
        var again = Directory.GetFiles(Path.Combine(seal, "Sealed"), "Lease*").Single(); var bytes = File.ReadAllBytes(again);
        Drop(again, Path.Combine(seal, "Drop here"), "Lease again.docx"); var through = SealPass();
        Expect("266 a genuine sealed file dropped in again passes through as it is", through is { Handled: 1, Problems: 0 } && File.ReadAllBytes(Path.Combine(seal, "Sealed", "Lease again.docx")).SequenceEqual(bytes));
        bytes[100] ^= 1; File.WriteAllBytes(Path.Combine(seal, "Drop here", "Lease bad.docx"), bytes); through = SealPass();
        Expect("266b one that was changed does not", through is { Handled: 0, Problems: 1 } && File.Exists(Path.Combine(seal, "Problems", "Lease bad.docx")));

        // ---- the switch
        string Settings() => File.ReadAllText(Path.Combine(seal, "settings.json"));
        string[] setup = ["setup", "--share", share, "--department", "Leasing Department", "--made-for", "Tenants", "--box-folder", box, "--home", home.Root, "--key-file", "--no-autostart", "--no-downloads"];
        cli([.. setup, "--records", "off"]); var off = Settings(); cli(setup); var kept = Settings(); var count = Records(RecordStore.Local(home)).Length;
        Drop(F("added.docx"), Path.Combine(seal, "Drop here"), "Private.docx"); SealPass();
        Expect("267 records can be turned off, and setup run again keeps that", off.Contains("\"records\": false") && kept.Contains("\"records\": false") && Records(RecordStore.Local(home)).Length == count);

        // ================================================================ the command
        var c = cli(["check", F("resaved.docx"), "--trust", it.Trust, "--share", share, "--home", Path.Combine(root, "cli-home"), "--json"]);
        RecordStore.Save(RecordStore.Shared(share), leaseRecord);
        c = cli(["check", F("resaved.docx"), "--trust", it.Trust, "--share", share, "--home", Path.Combine(root, "cli-home2"), "--json"]);
        var json = JsonNode.Parse(c.Out)![0]!;
        Expect("270 check --json tells about the copy and still fails", c.Code == 1 && (string)json["status"]! == "NO_SEAL" && !(bool)json["ok"]! && (string)json["content"]!["code"]! == "MATCH" && (string)json["content"]!["original"]!["signer"]! == "Marketing Department", c.Out + c.Err);
        c = cli(["check", F("resaved.docx"), "--trust", it.Trust, "--home", Path.Combine(root, "cli-home2")]);
        Expect("270b the plain answer too, from what this computer already has", c.Code == 1 && c.Out.Contains("NO SEAL") && c.Out.Contains("The words match a sealed document.") && !c.Out.Contains("VERIFIED"), c.Out);
        c = cli(["check", F("resaved.docx"), "--trust", it.Trust, "--home", Path.Combine(root, "cli-home3")]);
        Expect("270c a computer with no records says nothing about content", c.Code == 1 && !c.Out.Contains("sealed document"), c.Out);
        c = cli(["seal", F("cut.docx"), "--department", "Marketing Department", "--made-by", "J", "--made-for", "T", "--what", "Lease", "--out", F("cut.sealed.docx"), "--home", it.Root]);
        var c2 = cli(["records", "add", F("cut.sealed.docx"), "--department", "Marketing Department", "--home", it.Root]); var c3 = cli(["seal", F("x.bin"), "--department", "Marketing Department", "--made-by", "J", "--made-for", "T", "--what", "Bin", "--home", it.Root]);
        Expect("271 seal keeps a record, records add works on a sealed file, and a file with no words is sealed all the same", c.Code == 0 && c2.Code == 0 && c3.Code == 0 && c3.Out.Contains("Sealed x.bin") && c3.Out.Contains("No content record") && Records(RecordStore.Local(it)).Length >= 1, c.Err + c2.Err + c3.Err + c3.Out);
    }

    // ------------------------------------------------------------------------------------------ pictures and PDF files (a Mac with the reader built)
    private sealed record Page(string[] Lines, string Extra = "", string Notes = "");
    /// <summary>A small real PDF. "Again" writes the same pages another way: another order of objects, other numbers, another way of placing each line.</summary>
    private static string Pdf(string path, Page[] pages, string title = "Lease", bool again = false, (int Id, string Body)[]? more = null, string resources = "")
    {
        var ms = new MemoryStream(); var at = new SortedDictionary<int, long>(); void Out(string s) => ms.Write(Encoding.Latin1.GetBytes(s));
        void Obj(int id, string body) { at[id] = ms.Length; Out($"{id} 0 obj\n{body}\nendobj\n"); }
        int Id(int k) => again ? 900 - k : k;
        Out("%PDF-1.4\n");
        var jobs = new List<Action> { () => Obj(Id(1), $"<</Type/Catalog/Pages {Id(2)} 0 R>>"), () => Obj(Id(2), $"<</Type/Pages/Count {pages.Length}/Kids[{string.Join(' ', pages.Select((_, i) => $"{Id(10 + 2 * i)} 0 R"))}]>>"),
            () => Obj(Id(3), "<</Type/Font/Subtype/Type1/BaseFont/Helvetica/Encoding/WinAnsiEncoding>>"), () => Obj(Id(4), $"<</Title({title})>>") };
        for (int i = 0; i < pages.Length; i++)
        {
            int k = i; var y = 720; var text = new StringBuilder();
            foreach (var l in pages[k].Lines) { var esc = l.Replace("(", "\\(").Replace(")", "\\)"); text.Append(again ? $"BT /F1 11.0 Tf 1 0 0 1 72 {y} Tm ({esc}) Tj ET\n" : $"BT /F1 11 Tf 72 {y} Td ({esc}) Tj ET\n"); y -= 22; }
            text.Append(pages[k].Extra);
            jobs.Add(() => Obj(Id(10 + 2 * k), $"<</Type/Page/Parent {Id(2)} 0 R/MediaBox[0 0 612 792]/Resources<</Font<</F1 {Id(3)} 0 R>>{resources}>>/Contents {Id(11 + 2 * k)} 0 R{(pages[k].Notes.Length > 0 ? $"/Annots[{pages[k].Notes}]" : "")}>>"));
            jobs.Add(() => Obj(Id(11 + 2 * k), $"<</Length {text.Length}>>\nstream\n{text}\nendstream"));
        }
        if (again) jobs.Reverse(); foreach (var j in jobs) j();
        foreach (var (id, body) in more ?? []) Obj(id, body);
        var xref = ms.Length; Out($"xref\n0 1\n0000000000 65535 f \n"); foreach (var (id, off) in at) Out($"{id} 1\n{off:0000000000} 00000 n \n");
        Out($"trailer\n<</Size 1000/Root {Id(1)} 0 R/Info {Id(4)} 0 R>>\nstartxref\n{xref}\n%%EOF\n");
        File.WriteAllBytes(path, ms.ToArray()); return path;
    }

    private static (int W, int H, byte[] Rgb) Draw(int w, int h, int seed)
    {
        var r = new Random(seed); var rgb = new byte[w * h * 3]; int c = r.Next(200);
        var blobs = Enumerable.Range(0, 14).Select(_ => (x: r.NextDouble(), y: r.NextDouble(), s: 0.05 + 0.2 * r.NextDouble(), v: new[] { r.Next(-120, 120), r.Next(-120, 120), r.Next(-120, 120) })).ToArray();
        Parallel.For(0, h, y =>
        {
            for (int x = 0; x < w; x++)
            {
                double fx = x / (double)w, fy = y / (double)h; Span<double> p = [90 + 60 * fx, 100 + 50 * fy, 80 + c / 4.0];
                foreach (var b in blobs) { var d = Math.Exp(-((fx - b.x) * (fx - b.x) + (fy - b.y) * (fy - b.y)) / (b.s * b.s)); for (int k = 0; k < 3; k++) p[k] += b.v[k] * d; }
                var tex = ((x * 24 / w + y * 16 / h) & 1) * 14;
                for (int k = 0; k < 3; k++) rgb[(y * w + x) * 3 + k] = (byte)Math.Clamp(p[k] + tex, 0, 255);
            }
        });
        return (w, h, rgb);
    }
    private static string Bmp(string path, (int W, int H, byte[] Rgb) im)
    {
        int row = (im.W * 3 + 3) & ~3; var b = new byte[54 + row * im.H];
        b[0] = (byte)'B'; b[1] = (byte)'M'; void I(int at, int v) => BitConverter.TryWriteBytes(b.AsSpan(at), v);
        I(2, b.Length); I(10, 54); I(14, 40); I(18, im.W); I(22, im.H); b[26] = 1; b[28] = 24; I(34, row * im.H); I(38, 2835); I(42, 2835);
        for (int y = 0; y < im.H; y++) for (int x = 0; x < im.W; x++) for (int k = 0; k < 3; k++) b[54 + (im.H - 1 - y) * row + x * 3 + k] = im.Rgb[(y * im.W + x) * 3 + 2 - k];
        File.WriteAllBytes(path, b); return path;
    }
    private static string Sips(string from, string to, params string[] how)
    {
        using var p = Process.Start(new ProcessStartInfo("/usr/bin/sips", [.. how, from, "--out", to]) { RedirectStandardOutput = true, RedirectStandardError = true })!;
        p.StandardOutput.ReadToEnd(); p.WaitForExit(); return to;
    }
    /// <summary>The picture stored turned, with the camera's note that says how to turn it back.</summary>
    private static string Noted(string dir, (int W, int H, byte[] Rgb) im, int turn)
    {
        bool side = turn >= 5; int w = side ? im.H : im.W, h = side ? im.W : im.H; var o = new byte[w * h * 3];
        for (int y = 0; y < im.H; y++) for (int x = 0; x < im.W; x++)
        {
            // where the point (x, y) that a person sees sits in the stored picture, for each of the eight notes in the EXIF standard
            var (sx, sy) = turn switch { 1 => (x, y), 2 => (im.W - 1 - x, y), 3 => (im.W - 1 - x, im.H - 1 - y), 4 => (x, im.H - 1 - y), 5 => (y, x), 6 => (y, im.W - 1 - x), 7 => (im.H - 1 - y, im.W - 1 - x), _ => (im.H - 1 - y, x) };
            Array.Copy(im.Rgb, (y * im.W + x) * 3, o, (sy * w + sx) * 3, 3);
        }
        var plain = File.ReadAllBytes(Sips(Bmp(Path.Combine(dir, $"turn{turn}.bmp"), (w, h, o)), Path.Combine(dir, $"turn{turn}.jpg"), "-s", "format", "jpeg", "-s", "formatOptions", "90"));
        byte[] exif = [0xFF, 0xE1, 0, 34, .. "Exif\0\0MM\0*\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0"u8, (byte)turn, 0, 0, 0, 0, 0, 0];
        var path = Path.Combine(dir, $"noted{turn}.jpg"); File.WriteAllBytes(path, [.. plain[..2], .. exif, .. plain[2..]]); return path;
    }

    public static void RunMac(Action<string, bool, string> expect, string tempRoot, DateTimeOffset now, Func<string, string, string, int, Home> company, Func<Home, string, int, SigningIdentity> department)
    {
        void Expect(string name, bool ok, string detail = "") => expect(name, ok, detail);
        var files = Path.Combine(tempRoot, "looks"); Directory.CreateDirectory(files); string F(string n) => Path.Combine(files, n);
        var it = company("looks-it", "Example Property Group", "IT Department", 30); var marketing = department(it, "Marketing Department", 365); var trust = TrustPolicy.FromFolder(it.Trust, now); int n = 0;
        RecordStore Store(params string[] made)
        {
            var f = Path.Combine(files, "store" + n++); Directory.CreateDirectory(f);
            foreach (var file in made)
            {
                var s = Sealer.Seal(file, marketing, new Dictionary<string, string> { ["Made by"] = "J. Smith", ["Made for"] = "Leasing team", ["What it is"] = Path.GetFileNameWithoutExtension(file) }, F("s" + n++ + Path.GetExtension(file)));
                RecordStore.Save(f, ContentRecord.Make(s, marketing, out var why) ?? throw new InvalidOperationException(why));
            }
            return RecordStore.At(f);
        }
        ContentFinding Find(string file, RecordStore store) { var f = ContentMatch.Find(file, store, trust, now); Seen.Add(f); return f; }
        void Is(string name, string code, ContentFinding f, params string[] says) { var text = ContentMatch.Render(f); Expect(name, f.Code == code && says.All(text.Contains), $"wanted {code}, got {f.Code}: {text.Replace('\n', '|')}"); }

        // ================================================================ pictures
        var view = Draw(1500, 1000, 7); var photo = Sips(Bmp(F("view.bmp"), view), F("view.jpg"), "-s", "format", "jpeg", "-s", "formatOptions", "92");
        var pictures = Store([photo, .. Enumerable.Range(20, 6).Select(i => Sips(Bmp(F($"o{i}.bmp"), Draw(900, 600, i)), F($"o{i}.jpg"), "-s", "format", "jpeg"))]);
        Is("300 a picture saved again smaller and weaker, the way a chat app does it, looks like the sealed one", "LOOKS_LIKE", Find(Sips(photo, F("chat.jpg"), "-Z", "800", "-s", "format", "jpeg", "-s", "formatOptions", "45"), pictures), "This looks like a sealed picture.", "Marketing Department", "What it is: view");
        Expect("300b a picture is never said to match", !ContentMatch.Render(Seen[^1]).Contains("match", StringComparison.OrdinalIgnoreCase));
        Is("301 as a PNG file", "LOOKS_LIKE", Find(Sips(photo, F("view.png"), "-s", "format", "png"), pictures));
        Is("302 as a HEIC file", "LOOKS_LIKE", Find(Sips(photo, F("view.heic"), "-s", "format", "heic"), pictures));
        var edited = (view.W, view.H, Rgb: (byte[])view.Rgb.Clone()); for (int y = 700; y < 900; y++) for (int x = 1100; x < 1400; x++) { var i = (y * 1500 + x) * 3; edited.Rgb[i] = 250; edited.Rgb[i + 1] = 250; edited.Rgb[i + 2] = 250; }
        Is("303 a covered corner is found and its place is named", "LOOKS_DIFFERENT", Find(Sips(Bmp(F("edit.bmp"), edited), F("edit.jpg"), "-s", "format", "jpeg"), pictures), "The bottom right", "belong to the sealed picture, not to this one");
        Is("304 a different picture is unknown", "NONE", Find(Bmp(F("new.bmp"), Draw(1500, 1000, 99)), pictures));
        Is("305 a picture turned on its side is recognised, and that is said", "LOOKS_LIKE", Find(Sips(photo, F("side.jpg"), "-r", "90"), pictures), "turned or mirrored");
        var noted = Enumerable.Range(1, 8).Select(t => Find(Noted(files, (view.W, view.H, view.Rgb), t), pictures)).ToList();
        Expect("306 the camera's own note about turning is followed, all eight kinds", noted.All(f => f.Code == "LOOKS_LIKE" && !f.Explain.Contains("turned")), string.Join(", ", noted.Select((f, i) => $"{i + 1} {f.Code}{(f.Explain.Contains("turned") ? " turned" : "")}")));
        void Cannot(string name, string file, string? says = null) { var clock = Stopwatch.StartNew(); var f = Find(file, pictures); Expect(name, f.Code == "CANNOT_COMPARE" && clock.Elapsed < TimeSpan.FromSeconds(10) && (says == null || f.Explain.Contains(says)), $"{f.Code} after {clock.Elapsed.TotalSeconds:0.0}s: {f.Explain}"); }
        File.WriteAllBytes(F("half.jpg"), File.ReadAllBytes(photo)[..20_000]); { var f = Find(F("half.jpg"), pictures); Expect("307 half a picture is never said to look like the sealed one", f.Code is "NONE" or "CANNOT_COMPARE" or "LOOKS_DIFFERENT", f.Code); }
        Cannot("308 a tiny picture cannot be compared", Bmp(F("tiny.bmp"), Draw(20, 20, 1)), "too small");
        var huge = File.ReadAllBytes(F("view.bmp")); BitConverter.TryWriteBytes(huge.AsSpan(18), 59_000); BitConverter.TryWriteBytes(huge.AsSpan(22), 59_000); File.WriteAllBytes(F("huge.bmp"), huge);
        Cannot("309 a file that claims an enormous picture is refused before it takes the memory", F("huge.bmp"));
        // Two smooth colour fades look alike without one being a copy of the other. October's study showed this is where a picture check goes wrong, so nothing is claimed.
        (int W, int H, byte[] Rgb) Fade(int r, int g, int b) { var px = new byte[900 * 600 * 3]; for (int y = 0; y < 600; y++) for (int x = 0; x < 900; x++) { int i = (y * 900 + x) * 3; double s = x / 1800.0 + y / 1200.0; px[i] = (byte)(r * s); px[i + 1] = (byte)(g * s); px[i + 2] = (byte)(b * s); } return (900, 600, px); }
        var fades = Store([Sips(Bmp(F("fade1.bmp"), Fade(200, 190, 210)), F("fade1.jpg"), "-s", "format", "jpeg")]);
        { var other = Find(Sips(Bmp(F("fade2.bmp"), Fade(202, 191, 212)), F("fade2.jpg"), "-s", "format", "jpeg"), fades); Expect("311 a plain colour fade is never said to be a copy of another one", other.Code is "NONE" or "UNSURE" && other.Seal == null, other.Code); }
        Is("312 a smaller copy of the same plain fade is not claimed either, it says it cannot tell", "UNSURE", Find(Sips(F("fade1.jpg"), F("fade1b.jpg"), "-Z", "600", "-s", "format", "jpeg"), fades), "nothing is claimed");
        File.WriteAllBytes(F("noise.jpg"), [0xFF, 0xD8, 0xFF, 0xE0, .. RandomNumberGenerator.GetBytes(4000)]); Cannot("310 noise that starts like a picture cannot be compared", F("noise.jpg"));

        // ================================================================ PDF files
        Page[] lease = [new(Lease[..5].Select(l => l.Length > 90 ? l[..90] : l).ToArray()), new([.. Lease[5..].Select(l => l.Replace('é', 'e')), "Signed for the owner by the leasing office."])];
        var original = Pdf(F("Lease 12.pdf"), lease); var known = Store(original); Page[] First(Func<Page, Page> change) => [change(lease[0]), lease[1]];
        Is("320 a PDF written again by another program is recognised", "MATCH", Find(Pdf(F("again.pdf"), lease, again: true), known), "The words match a sealed document.");
        Expect("320b (that test really used another file)", !File.ReadAllBytes(F("again.pdf")).SequenceEqual(File.ReadAllBytes(original)));
        Is("321 one changed amount is found", "DIFFERENT", Find(Pdf(F("amount.pdf"), First(p => p with { Lines = [.. p.Lines.Select(l => l.Replace("2,400", "2,900"))] })), known), "Page 1");
        Is("322 a block drawn on the page is found though the words are all still there", "PAGE", Find(Pdf(F("box.pdf"), First(p => p with { Extra = "0.3 0.3 0.3 rg 100 200 300 200 re f\n" })), known), "Page 1");
        Is("322b and a white box over a single line", "DETAIL", Find(Pdf(F("line.pdf"), First(p => p with { Extra = "1 1 1 rg 70 694 500 18 re f\n" })), known), "Page 1");
        Is("323 a small box over one amount is found", "DETAIL", Find(Pdf(F("small.pdf"), First(p => p with { Extra = "0 0 0 rg 300 694 30 14 re f\n" })), known), "Page 1");
        Is("324 a note added over the page is said", "CHANGED", Find(Pdf(F("note.pdf"), First(p => p with { Notes = "<</Type/Annot/Subtype/Text/Rect[500 20 510 30]/F 2/Contents(Rent is waived)>>" })), known), "the notes and marks on the pages");
        Is("325 a link with another address is said", "CHANGED", Find(Pdf(F("link.pdf"), First(p => p with { Notes = "<</Type/Annot/Subtype/Link/Border[0 0 0]/Rect[72 690 300 710]/A<</S/URI/URI(https://example.com/pay)>>>>" })), known), "the link addresses");
        Is("326 invisible words are not called a match", "DIFFERENT", Find(Pdf(F("hidden.pdf"), First(p => p with { Extra = "BT 3 Tr /F1 11 Tf 72 100 Td (The rent is 900 dollars.) Tj ET\n" })), known));
        Is("327 a missing page is found", "DIFFERENT", Find(Pdf(F("onepage.pdf"), lease[..1]), known), "This file has 1 pages and the sealed one has 2");
        Is("328 another title is said", "CHANGED", Find(Pdf(F("title.pdf"), lease, title: "Paid in full"), known), "the title");
        var sealedPdf = Sealer.Seal(original, marketing, new Dictionary<string, string> { ["Made by"] = "J", ["Made for"] = "T", ["What it is"] = "Lease" }, F("sealed.pdf"));
        Is("329 a PDF that still carries a seal is read without the seal block", "MATCH", Find(sealedPdf, known));
        Cannot("330 a PDF with no words is not compared", Pdf(F("blank.pdf"), [new([], "0 0 0 rg 100 100 300 300 re f\n")]), "no words");
        Cannot("331 a PDF with too many pages is refused", Pdf(F("many.pdf"), Enumerable.Range(0, 301).Select(i => new Page(["Page " + i])).ToArray()), "more pages");
        // Ten forms that each draw the next one ten times over: ten million drawings from a tiny file.
        var forms = Enumerable.Range(0, 9).Select(i => (700 + i, $"<</Type/XObject/Subtype/Form/BBox[0 0 9 9]/Resources<</XObject<</X {701 + i} 0 R>>>>/Length 50>>\nstream\n{string.Concat(Enumerable.Repeat("/X Do ", 8))}  \nendstream")).ToArray();
        var nestClock = Stopwatch.StartNew(); var nest = Find(Pdf(F("nest.pdf"), [new(lease[0].Lines, "/X Do\n")], more: forms, resources: "/XObject<</X 700 0 R>>"), known);
        Expect("332 a PDF of drawings inside drawings ends quickly and is no match", nest.Code is "CANNOT_COMPARE" or "DIFFERENT" && nestClock.Elapsed < TimeSpan.FromSeconds(10), nest.Code + " " + nest.Explain);
        File.WriteAllBytes(F("noise.pdf"), [.. "%PDF-1.7\n"u8, .. RandomNumberGenerator.GetBytes(4000)]); Cannot("333 noise that starts like a PDF cannot be compared", F("noise.pdf"));

        // ================================================================ the reader itself
        using (var p = Process.Start(new ProcessStartInfo(ContentReader.HelperPath, ["closed-off", photo, "10"]) { RedirectStandardOutput = true })!)
        { var said = p.StandardOutput.ReadToEnd().Trim(); p.WaitForExit(); Expect("340 the reader cannot use the network, write a file or start a program", said == "closed" && !File.Exists(photo + ".written"), said); }
        var helper = ContentReader.HelperPath; ContentReader.HelperPath = F("nothing here");
        Cannot("341 where there is no reader the answer is that pictures cannot be compared, never a guess", photo, "cannot compare pictures yet"); ContentReader.HelperPath = helper;
    }

    public static bool Throws(Action a) { try { a(); return false; } catch (SealException) { return true; } }
    public static byte[] Alter(byte[] record, Action<JsonObject> change) { var o = (JsonObject)JsonNode.Parse(record)!; change(o); return Encoding.ASCII.GetBytes(o.ToJsonString()); }
    private static string Txt(string path, string text) { File.WriteAllText(path, text, new UTF8Encoding(false)); return path; }
    private static string Bytes(string path) { File.WriteAllBytes(path, RandomNumberGenerator.GetBytes(900)); return path; }
    private static string CutSeal(string sealedFile, string to) { File.WriteAllBytes(to, File.ReadAllBytes(sealedFile)[..(int)SealFormat.ReadTrailer(sealedFile)!.BodyLength]); return to; }
    private static string Bomb(string path)
    {
        using var z = new ZipArchive(File.Create(path), ZipArchiveMode.Create); using var s = z.CreateEntry("word/document.xml", CompressionLevel.SmallestSize).Open();
        s.Write(Encoding.ASCII.GetBytes($"<w:document {W}><w:body><w:p><w:r><w:t>")); var block = new byte[1 << 20]; Array.Fill(block, (byte)'a'); for (int i = 0; i < 300; i++) s.Write(block);
        return path;
    }
    private static string Styles(string path)
    {
        var chain = string.Concat(Enumerable.Range(0, 10_000).Select(i => $"<w:style w:type=\"paragraph\" w:styleId=\"s{i}\"><w:basedOn w:val=\"s{i + 1}\"/></w:style>"));
        Zip(path, [("word/styles.xml", $"<w:styles {W}>{chain}</w:styles>"), ("word/document.xml", $"<w:document {W}><w:body>{string.Concat(Enumerable.Repeat("<w:p><w:pPr><w:pStyle w:val=\"s0\"/></w:pPr><w:r><w:t>a b</w:t></w:r></w:p>", 39_000))}</w:body></w:document>")]);
        return path;
    }
}
