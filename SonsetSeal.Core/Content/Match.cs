using System.Text.Json.Nodes;
namespace SonsetSeal.Content;

/// <summary>
/// What the company's records say about a file that has no seal of its own. This is never a verification: no answer here uses the word VERIFIED,
/// and nothing here can make a check pass. Every sentence a person reads about content is in this file, so it can be translated in one place.
/// </summary>
/// <param name="Code">MATCH, LOSS, CHANGED, PAGE, DETAIL, TYPO, CROSS, SEVERAL, DIFFERENT, UNSURE, LOOKS_LIKE, LOOKS_DIFFERENT, SIGNER, BROKEN, NONE or CANNOT_COMPARE.</param>
/// <param name="Seal">Who sealed the original, when and what they said about it. Only given when it can fairly be shown beside this file.</param>
public sealed record ContentFinding(string Code, string Headline, string Explain, IReadOnlyList<string> Where, CheckDetails? Seal, string Limits)
{
    /// <summary>True when the company's records know this content in some form.</summary>
    public bool Known => Code is not ("NONE" or "CANNOT_COMPARE" or "UNSURE");
}

public static class ContentMatch
{
    private const double MinNear = 0.35;
    private const string DocLimits = "This is not a verification. Fonts, layout and file properties were not all checked, and a changed picture inside a page can go unseen. For proof, ask for the sealed file itself.";
    private const string PictureLimits = "This is not a verification. It cannot see small changes such as a few digits, a date or a word, gentle tints, blur, or changes made on purpose to pass this check. For proof, ask for the sealed file itself.";

    private static ContentFinding None(string what) => new("NONE", $"No sealed {what} on record looks like this.", "The company's records on this computer hold nothing close to it. A cropped or heavily changed copy also ends up here.", [], null, "This does not show that the file is false or that it was never sealed.");
    private static ContentFinding Cannot(string why) => new("CANNOT_COMPARE", "The content could not be compared.", why, [], null, "Nothing is known about this file.");

    /// <summary>Looks a file up in the records this computer holds. The file's own seal is not considered here: the seal check does that first.</summary>
    public static ContentFinding Find(string path, Home home, TrustPolicy trust, DateTimeOffset now) => Find(path, RecordStore.At(RecordStore.Local(home)), trust, now);

    internal static ContentFinding Find(string path, RecordStore store, TrustPolicy trust, DateTimeOffset now)
    {
        if (store.Count == 0) return Cannot("This computer holds no content records from the company yet.");
        long length;
        try { length = new FileInfo(path).Length; if (SealFormat.ReadTrailer(path) is { } t) length = t.BodyLength; }
        catch (SealException) { return Cannot("The file carries a damaged seal of its own."); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return Cannot("I could not read the file."); }
        var reading = ContentReader.Read(path, length);
        if (reading.Why != null) return Cannot(reading.Why);
        try { return reading.Doc != null ? Document(reading.Doc, store, trust, now) : Picture(reading.Picture!, store, trust, now); }
        catch (CannotReadException e) { return Cannot(e.Message); }
    }

    private static ContentFinding? Refused(List<RecordCheck> failed, string what)
    {
        if (failed.Count == 0) return null;
        var f = failed.FirstOrDefault(x => x.Status is not ("DAMAGED" or "SEAL_BROKEN")) ?? failed[0];
        return f.Status is "DAMAGED" or "SEAL_BROKEN"
            ? new("BROKEN", "A record was found, but it is not genuine. Nothing is confirmed.", f.Reason, [], null, "Treat this file as unknown.")
            : new("SIGNER", f.Status == "CANNOT_CONFIRM" ? $"A sealed {what} like this is on record, but its signer cannot be confirmed right now." : $"A sealed {what} like this is on record, but its signer cannot be trusted. Nothing is confirmed.", f.Reason, [], null, "Treat this file as unknown.");
    }

    // ------------------------------------------------------------------------------------------------------------ documents

    private sealed record Hit(string How, RecordView View) { public JsonObject Doc => View.Doc!; public string S(string k) => (string)View.Doc![k]!; }

    private static readonly Dictionary<string, string> PartNames = new()
    {
        ["header"] = "the header", ["footer"] = "the footer", ["notes"] = "the footnotes", ["comments"] = "the comments", ["title"] = "the title", ["author"] = "the author", ["subject"] = "the subject",
        ["keywords"] = "the keywords", ["description"] = "the description", ["customprops"] = "the custom properties", ["links"] = "the link addresses", ["pdflinks"] = "the link addresses", ["extrels"] = "the outside references",
        ["images"] = "the pictures", ["fields"] = "the field codes", ["hffields"] = "the header and footer field codes", ["deltext"] = "the tracked deletions", ["alt"] = "the fallback text", ["vis"] = "the hidden or unreadable text",
        ["sdt"] = "the form controls", ["customxml"] = "the linked data", ["tables"] = "the table layout", ["charts"] = "the charts", ["embeddings"] = "the embedded files", ["forms"] = "the form fields", ["annots"] = "the notes and marks on the pages",
        ["sheets"] = "the sheet names", ["formulas"] = "the formulas", ["values"] = "the cell values", ["numfmt"] = "the number formats", ["hiddenrows"] = "the hidden rows or columns", ["wbprops"] = "the workbook settings", ["names"] = "the named ranges",
        ["condfmt"] = "the conditional formats", ["dxfs"] = "the format rules", ["validation"] = "the data rules", ["xcomments"] = "the cell notes", ["pdf_tr3"] = "the invisible text", ["pdf_imgs"] = "the pictures on the pages",
        ["ins"] = "the tracked insertions", ["del"] = "the tracked deletions", ["hidden"] = "the hidden text", ["hidden_sheets"] = "the hidden sheets", ["macros"] = "the macros"
    };
    private static string PartName(string k) => k.StartsWith("lk_", StringComparison.Ordinal) ? "look alike or invisible characters" : PartNames.TryGetValue(k, out var n) ? n : "another part";
    private static string Listed(IEnumerable<string> parts) { var l = parts.Select(PartName).Distinct().ToList(); return l.Count <= 1 ? string.Concat(l) : string.Join(", ", l.Take(l.Count - 1)) + " and " + l[^1]; }

    private static ContentFinding Document(DocPrint p, RecordStore store, TrustPolicy trust, DateTimeOffset now)
    {
        var hits = new List<Hit>(); var failed = new List<RecordCheck>();
        foreach (var (e, how) in store.ForDocument(p))
        {
            var r = store.Read(e) is { } bytes ? ContentRecord.Verify(bytes, trust, now) : new("DAMAGED", "The company's record cannot be read.", null);
            // The index only suggested this record. From here on only what the verified record itself says counts.
            if (r.View?.Doc is not { } d) { failed.Add(r); continue; }
            var real = (string)d["text_sha256"]! == p.TextSha ? "exact" : (string)d["body_sha256"]! == p.BodySha ? "body" : "near";
            hits.Add(new(real, r.View));
        }
        if (hits.Count == 0) return Refused(failed, "document") ?? None("document");
        // The same words sealed in another kind of file is another sealed document: prefer the same kind, so the other parts can be compared too.
        if (hits.Any(h => h.S("type") == p.Type)) hits = hits.Where(h => h.S("type") == p.Type).ToList();
        var exact = hits.Where(h => h.How == "exact").OrderByDescending(h => h.View.Details.SealedAt).ToList();
        var body = hits.Where(h => h.How == "body").OrderByDescending(h => h.View.Details.SealedAt).ToList();
        if (exact.Count > 0)
        {
            var different = exact.GroupBy(h => h.View.SignerSha + "|" + string.Join("|", h.View.Details.Claims.Select(c => c.Key + "=" + c.Value))).Select(g => g.First()).ToList();
            var first = SameWords(p, exact[0], bodyOnly: false);
            if (different.Count == 1 || first.Code != "MATCH") return first;
            return new("SEVERAL", "The words match more than one sealed document.", $"{different.Count} different seals carry exactly these words, so the file cannot be tied to one of them.",
                different.Take(6).Select(h => $"{Names.Label(h.View.Details.Signer, h.View.Details.Organisation)}, {Time.Day(h.View.Details.SealedAt)}: {h.View.Details.Claims.First(c => c.Key == "What it is").Value}").ToList(), null, DocLimits);
        }
        if (body.Count > 0) return SameWords(p, body[0], bodyOnly: true);
        return NearWords(p, hits);
    }

    private static ContentFinding SameWords(DocPrint p, Hit h, bool bodyOnly)
    {
        var missing = new List<string>(); var changed = new List<string>();
        CompareParts(p, h.Doc, missing, changed, bodyOnly);
        var words = bodyOnly ? "The main text matches" : "The words match";
        var pages = PagesThatDiffer(p, h.Doc, out var details, out var sealedPages);
        var said = $"All {p.Words:N0} words {(bodyOnly ? "of the main text " : "")}are the same as in the sealed document.";
        ContentFinding Is(string code, string headline, string explain, List<string>? where = null) => new(code, headline, said + explain, where ?? [], h.View.Details, DocLimits);
        if (pages.Count > 0 || sealedPages != null)
            return Is("PAGE", $"{words}, but a page looks different.", " The change may be a box, a picture, a stamp or a note drawn over the page.", [.. pages.Select(n => $"Page {n}"), .. sealedPages == null ? Array.Empty<string>() : [sealedPages]]);
        if (changed.Count > 0) return Is("CHANGED", $"{words}, but something else differs.", $" What differs: {Listed(changed)}.");
        if (details.Count > 0) return Is("DETAIL", $"{words}, but small details on a page look different.", "", details.Select(n => $"Page {n}").ToList());
        if (missing.Count > 0) return Is("LOSS", $"{words}, but some parts are missing.", $" Missing here: {Listed(missing)}. Saving in another program often drops such parts, and removing them on purpose looks the same.");
        if (h.S("type") != p.Type) return Is("CROSS", $"{words}, but the sealed document is another kind of file.", " Its pages and other parts were not compared.");
        return Is("MATCH", $"{words} a sealed document.", "");
    }

    private static ContentFinding NearWords(DocPrint p, List<Hit> hits)
    {
        var ranked = hits.Select(h => (h, same: SharedParagraphs(p, h.Doc), near: Norm.MhEqual(p.Mh, Norm.MhParse(h.S("mh"))))).OrderByDescending(x => x.same).ThenByDescending(x => x.near).ToList();
        var (best, same, near) = ranked[0];
        if (near / 64.0 < MinNear) return None("document");
        if (ranked.Count > 1 && ranked.Skip(1).Any(x => x.h.View.FileSha != best.View.FileSha && same - x.same < 2))
            return new("UNSURE", "More than one sealed document is almost the same as this.", "They are about equally close, as versions of one template are, so nothing is claimed.", [], null, DocLimits);
        if (best.S("typo_sha256") == p.TypoSha)
            return new("TYPO", "The words match except for quote marks, joined letters or line breaks.", "The words are the same once those are evened out. Nothing else in the text differs.", Locate(p, best.Doc), best.View.Details, DocLimits);
        var total = best.Doc["secs"]!.AsArray().Sum(s => Hashes(s!).Length);
        var what = best.View.Details.Claims.First(c => c.Key == "What it is").Value;
        var where = Locate(p, best.Doc);
        if (best.S("vis_sha256") == p.VisSha) where.Insert(0, "Only invisible characters differ. A reader would not see a change.");
        return new("DIFFERENT", "The words are different from the sealed document.",
            $"The closest sealed document is {Display.Safe(what)}, sealed on {Time.Day(best.View.Details.SealedAt)}. {same} of its {total} paragraphs are the same here. This file is not that document, and nothing its seal says applies to this file.",
            where, null, "It may be an edited copy, another version, or another document made from the same template.");
    }

    private static string[] Hashes(JsonNode sec) => ((string)sec["p"]!).Split(',', StringSplitOptions.RemoveEmptyEntries);

    private static int SharedParagraphs(DocPrint p, JsonObject rd)
    {
        var left = new Dictionary<string, int>();
        foreach (var s in rd["secs"]!.AsArray()) foreach (var h in Hashes(s!)) left[h] = left.GetValueOrDefault(h) + 1;
        int same = 0; foreach (var s in p.Secs) foreach (var h in s.Ph) if (left.TryGetValue(h, out var c) && c > 0) { same++; left[h] = c - 1; }
        return same;
    }

    /// <summary>Pages whose look differs coarsely, and those where only a small spot differs.</summary>
    private static List<int> PagesThatDiffer(DocPrint p, JsonObject rd, out List<int> details, out string? count)
    {
        var pages = new List<int>(); details = []; count = null;
        if (p.Pics.Count == 0 || rd["pics"] is not JsonArray rp) return pages;
        if (rp.Count != p.Pics.Count) count = $"This file has {p.Pics.Count} pages and the sealed one has {rp.Count}";
        for (int i = 0; i < Math.Min(rp.Count, p.Pics.Count); i++)
        {
            if (Norm.GridDiffAt(p.Pics[i].Grid, (string)rp[i]!["g"]!, 2) > 2) { pages.Add(i + 1); continue; }
            if (i >= p.Fine.Count || rp[i]!["f"] is not { } f) continue;
            var a = Convert.FromHexString((string)f!); var b = p.Fine[i];
            if (a.Length == b.Length && Enumerable.Range(0, a.Length).Any(k => Math.Abs(a[k] - b[k]) >= 32)) details.Add(i + 1);
        }
        return pages;
    }

    private static readonly HashSet<string> CountedElsewhere = ["images", "media_files", "annots", "del_chars"];

    /// <summary>Missing: sealed but absent here, typical of a save in another program. Changed: different on both sides, or only here.</summary>
    private static void CompareParts(DocPrint p, JsonObject rd, List<string> missing, List<string> changed, bool sectionsToo)
    {
        var rc = rd["counters"]!.AsObject();
        foreach (var k in rc.Select(x => x.Key).Union(p.Counters.Keys).Where(k => !CountedElsewhere.Contains(k)))
        {
            int a = rc[k] is { } v ? (int)v : 0, b = p.Counters.GetValueOrDefault(k);
            if (a != b) (b < a ? missing : changed).Add(k);
        }
        var rp = rd["parts"]!.AsObject();
        foreach (var name in rp.Select(x => x.Key).Union(p.Parts.Keys))
        {
            var rec = rp[name] as JsonObject; bool here = p.Parts.TryGetValue(name, out var f);
            if (rec == null) changed.Add(name);
            else if (!here) missing.Add(name);
            else if ((string)rec["h"]! != f.H)
            {
                var items = ((string?)rec["i"])?.Split(',', StringSplitOptions.RemoveEmptyEntries).ToHashSet();
                (items != null && f.N < (int)rec["n"]! && f.Items.All(items.Contains) ? missing : changed).Add(name);
            }
        }
        if (sectionsToo)
        {
            static bool Side(string k) => k is "header" or "footer" or "notes" or "comments";
            var sides = rd["secs"]!.AsArray().Select(s => (n: (string)s!["n"]!, k: (string)s["k"]!, h: (string)s["h"]!)).Where(s => Side(s.k)).ToList();
            foreach (var r in sides) { var f = p.Secs.FirstOrDefault(s => s.Name == r.n); if (f.Name == null) missing.Add(r.k); else if (f.H != r.h) changed.Add(r.k); }
            foreach (var f in p.Secs.Where(s => Side(s.Kind) && !sides.Any(r => r.n == s.Name))) changed.Add(f.Kind);
        }
        if (missing.Contains("header") || missing.Contains("footer")) missing.Remove("hffields");
    }

    /// <summary>Where the words differ, by paragraph number. The words themselves are never shown: the record does not hold them.</summary>
    private static List<string> Locate(DocPrint p, JsonObject rd)
    {
        var res = new List<string>(); bool paged = (string)rd["type"]! == "pdf" && p.Type == "pdf";
        var old = rd["secs"]!.AsArray().Select(s => (n: (string)s!["n"]!, h: (string)s["h"]!, p: Hashes(s))).ToList();
        if (paged && old.Count != p.Secs.Count) res.Add($"This file has {p.Secs.Count} pages and the sealed one has {old.Count}");
        foreach (var s in p.Secs)
        {
            var i = old.FindIndex(o => o.n == s.Name);
            if (i < 0) res.Add($"{Place(s.Name)} is not in the sealed document"); else if (old[i].h != s.H) res.AddRange(Differences(Place(s.Name), s.Ph, old[i].p));
        }
        foreach (var o in old) if (!p.Secs.Any(s => s.Name == o.n)) res.Add($"{Place(o.n)} is missing here");
        return res.Count <= 12 ? res : [.. res.Take(12), $"And {res.Count - 12} more places"];
    }
    private static string Place(string n) => n.StartsWith("sheet:", StringComparison.Ordinal) ? "Sheet " + Display.Safe(n[6..]) : n.StartsWith("page ", StringComparison.Ordinal) ? "Page" + n[4..] : n switch { "body" => "Main text", "header" => "Header", "footer" => "Footer", "notes" => "Footnotes", _ => "Comments" };

    private static List<string> Differences(string label, string[] cur, string[] old)
    {
        int start = 0; while (start < cur.Length && start < old.Length && cur[start] == old[start]) start++;
        int end = 0; while (end < cur.Length - start && end < old.Length - start && cur[^(end + 1)] == old[^(end + 1)]) end++;
        int n = cur.Length - start - end, m = old.Length - start - end;
        if (n == m && cur.Order(StringComparer.Ordinal).SequenceEqual(old.Order(StringComparer.Ordinal))) return [$"{label}: the same paragraphs in another order"];
        if ((long)n * m > 4_000_000) return [$"{label}: many paragraphs differ, from paragraph {start + 1} on"];   // never build a table the size of a hostile file
        var dp = new int[n + 1, m + 1];
        for (int i = n - 1; i >= 0; i--) for (int j = m - 1; j >= 0; j--) dp[i, j] = cur[start + i] == old[start + j] ? dp[i + 1, j + 1] + 1 : Math.Max(dp[i + 1, j], dp[i, j + 1]);
        var res = new List<string>(); int a = 0, b = 0; var ins = new List<int>(); int del = 0;
        void Flush()
        {
            if (ins.Count > 0) res.Add($"{label}: paragraph{(ins.Count > 1 ? "s" : "")} {(ins.Count == 1 ? ins[0] : ins.Count == 2 ? $"{ins[0]} and {ins[1]}" : $"{ins[0]} to {ins[^1]}")} {(del > 0 ? "changed" : "added")}");
            else if (del > 0) res.Add($"{label}: {(del == 1 ? "a paragraph is" : $"{del} paragraphs are")} missing before paragraph {start + a + 1}");
            ins.Clear(); del = 0;
        }
        while (a < n || b < m)
        {
            if (a < n && b < m && cur[start + a] == old[start + b]) { Flush(); a++; b++; }
            else if (b < m && (a >= n || dp[a, b + 1] >= dp[a + 1, b])) { del++; b++; }
            else { ins.Add(start + a + 1); a++; }
        }
        Flush();
        return res;
    }

    // ------------------------------------------------------------------------------------------------------------ pictures

    private static ContentFinding Picture(Img image, RecordStore store, TrustPolicy trust, DateTimeOffset now)
    {
        const int noise = 11, bulk = 3, plain = 64; const double most = 0.25, shape = 0.03;   // measured in October 2026 and frozen (plain: December 2026)
        var turns = new Raster[8]; turns[0] = Raster.Make(image); for (int t = 1; t < 8; t++) turns[t] = turns[0].Turned(t);
        var looks = turns.Select(r => Dsc.Global(r).pdq).ToList();
        var failed = new List<RecordCheck>(); (int rank, int count, int sum, RecordView view, byte[] scores, int turn)? best = null; bool tooPlain = false;
        foreach (var (e, _, turn) in store.ForPicture(looks, within: 100, take: 8))
        {
            var r = store.Read(e) is { } bytes ? ContentRecord.Verify(bytes, trust, now) : new("DAMAGED", "The company's record cannot be read.", null);
            if (r.View?.Picture is not { } note) { failed.Add(r); continue; }
            var probe = turns[turn];
            if (Math.Abs(Math.Log((double)probe.W / probe.H / ((double)note.W / note.H))) > shape) continue;
            var scores = Dsc.Score(note.Desc, Dsc.Extract(probe, ContentRecord.PictureDesign));
            int differ = scores.Count(s => Dsc.Sc(s) > noise), loose = scores.Count(s => Dsc.Sc(s) > bulk), active = Math.Max(scores.Length / 4, scores.Count(Dsc.Act));
            int rank = differ == 0 ? 0 : (double)loose / active <= most ? 1 : 2;
            if (rank < 2 && Dsc.Detail(note.Desc) < plain) { tooPlain = true; continue; }   // two smooth colour fades look alike without being copies
            if (rank < 2 && (best == null || (rank, differ, scores.Sum(s => Dsc.Sc(s))).CompareTo((best.Value.rank, best.Value.count, best.Value.sum)) < 0)) best = (rank, differ, scores.Sum(s => Dsc.Sc(s)), r.View, scores, turn);
        }
        if (best is null && tooPlain)
            return new("UNSURE", "This picture is too plain to compare.", "It is mostly smooth colour, as many pictures are, so nothing is claimed about it.", [], null, PictureLimits);
        if (best is not { } b) return Refused(failed, "picture") ?? None("picture");
        var turned = b.turn == 0 ? "" : " It is turned or mirrored here.";
        if (b.rank == 0)
            return new("LOOKS_LIKE", "This looks like a sealed picture.", "The main shapes and colours agree with the sealed picture everywhere, allowing for saving again, resizing and a change of brightness." + turned, [], b.view.Details, PictureLimits);
        return new("LOOKS_DIFFERENT", "This looks like a sealed picture, but part of it is different.", "A logo, a border or an edit all show up here, and other parts may also have changed." + turned,
            Regions(b.scores, ContentRecord.PictureDesign.G, noise), b.view.Details, PictureLimits + " The details below belong to the sealed picture, not to this one.");
    }

    private static List<string> Regions(byte[] scores, int g, int noise)
    {
        var seen = new bool[g * g]; var found = new List<(int size, string words)>();
        for (int s = 0; s < g * g; s++)
        {
            if (seen[s] || Dsc.Sc(scores[s]) <= noise) continue;
            var todo = new Stack<int>([s]); seen[s] = true; double sx = 0, sy = 0; int n = 0;
            while (todo.TryPop(out var i))
            {
                int x = i % g, y = i / g; sx += x + 0.5; sy += y + 0.5; n++;
                for (int dy = -1; dy <= 1; dy++) for (int dx = -1; dx <= 1; dx++)
                { int nx = x + dx, ny = y + dy, j = ny * g + nx; if (nx >= 0 && ny >= 0 && nx < g && ny < g && !seen[j] && Dsc.Sc(scores[j]) > noise) { seen[j] = true; todo.Push(j); } }
            }
            string col = sx / n < g / 3.0 ? "left" : sx / n < g * 2 / 3.0 ? "" : "right", row = sy / n < g / 3.0 ? "top" : sy / n < g * 2 / 3.0 ? "" : "bottom";
            var place = row + col == "" ? "The middle" : row == "" ? "The " + col + " side" : col == "" ? "The " + row : "The " + row + " " + col;
            found.Add((n, $"{place}, about {Math.Max(1, (int)Math.Round(100.0 * n / (g * g)))} percent of the picture"));
        }
        return found.OrderByDescending(f => f.size).Take(6).Select(f => f.words).ToList();
    }

    /// <summary>The finding as plain lines, for the command line and for the note beside a file.</summary>
    public static string Render(ContentFinding f)
    {
        var l = new List<string> { f.Headline, f.Explain };
        l.AddRange(f.Where.Select(w => "  " + Display.Safe(w)));
        if (f.Seal is { } d)
        {
            l.Add($"  The original was sealed by {Display.Safe(Names.Label(d.Signer, d.Organisation))} on {Time.Full(d.SealedAt)}");
            l.AddRange(d.Claims.Select(c => $"  {c.Key}: {Display.Safe(c.Value)}"));
        }
        l.Add(f.Limits);
        return string.Join("\n", l.Where(x => x.Length > 0));
    }
}
