using System.Text;
using System.Text.Json.Nodes;
namespace SonsetSeal.Content;

/// <summary>Everything a record holds about a document: hashes of its words, its paragraphs and its other parts, and a coarse look of its pages. Never the words themselves.</summary>
internal sealed class DocPrint
{
    public const int FineW = 384, FineH = 512, FineCell = 8;   // the fine page look: 48 by 64 cells
    public const int MaxFinePages = 20, MaxParagraphs = 40_000, MaxChars = 8_000_000;
    public string Type = "", TextSha = "", VisSha = "", BodySha = "", TypoSha = "";
    public int Chars, Words;
    public readonly List<(string Name, string Kind, string H, string[] Ph)> Secs = [];
    public uint[] Mh = new uint[Norm.MH];
    public readonly List<(string Dh, string Grid)> Pics = [];
    public readonly List<byte[]> Fine = [];
    public Dictionary<string, int> Counters = [];
    public readonly SortedDictionary<string, (string H, int N, string[] Items)> Parts = new(StringComparer.Ordinal);

    private static byte[] FineCells(byte[] g)
    {
        int cw = FineW / FineCell, ch = FineH / FineCell; var res = new byte[cw * ch];
        for (int r = 0; r < ch; r++) for (int c = 0; c < cw; c++)
        {
            int s = 0; for (int y = 0; y < FineCell; y++) for (int x = 0; x < FineCell; x++) s += g[(r * FineCell + y) * FineW + c * FineCell + x];
            res[r * cw + c] = (byte)(s / (FineCell * FineCell));
        }
        return res;
    }

    public static DocPrint Of(DocData d)
    {
        if (d.Secs.Sum(s => (long)s.Paras.Count) > MaxParagraphs || d.Secs.Sum(s => s.Paras.Sum(p => (long)p.Length)) > MaxChars)
            throw new CannotReadException("The document has more text than this check will compare.");
        var f = new DocPrint { Type = d.Type, Counters = d.Counters.Where(k => k.Value != 0 || k.Key == "annots").ToDictionary(k => k.Key, k => k.Value) };
        var all = new StringBuilder(); var vis = new StringBuilder(); var body = new StringBuilder();
        var visItems = new List<string>(); var raws = new List<string>();
        foreach (var s in d.Secs)
        {
            var paras = new List<string>();
            for (int i = 0; i < s.Paras.Count; i++)
            {
                var p = Norm.Apply(s.Paras[i], NM.Strict); if (p.Length == 0) continue;
                var fl = i < s.Flags.Count ? s.Flags[i] : ""; if (fl.Length > 0) visItems.Add($"{s.Name}#{paras.Count}:{fl}");
                paras.Add(p);
            }
            raws.AddRange(s.Paras);
            var text = string.Join(' ', paras);
            f.Secs.Add((s.Name, s.Kind, Norm.Sha(text, 16), paras.Select(p => Norm.Sha(p, 12)).ToArray()));
            if (all.Length > 0) all.Append(' '); all.Append(text);
            if (s.Kind is "body" or "page" or "sheet") { if (body.Length > 0) body.Append(' '); body.Append(text); }
            vis.Append(Norm.Apply(string.Join(' ', s.Paras), NM.Vis)).Append(' ');
        }
        var full = all.ToString(); var typo = Look.TypoFold(full);
        f.TextSha = Norm.Sha(full); f.BodySha = Norm.Sha(body.ToString()); f.TypoSha = Norm.Sha(typo);
        f.VisSha = Norm.Sha(Norm.Apply(vis.ToString(), NM.Strict));
        f.Chars = full.Length; f.Words = full.Length == 0 ? 0 : full.Split(' ').Length;
        f.Mh = Norm.MinHash(Norm.Shingles(Norm.Tokens(typo)));
        foreach (var g in d.Pics) { var (dh, grid) = Norm.PicFp(g); f.Pics.Add((Norm.DhHex(dh), grid)); }
        foreach (var kv in Look.Count(raws)) f.Counters[kv.Key] = kv.Value;
        foreach (var g in d.PicsFine) f.Fine.Add(FineCells(g));
        if (visItems.Count > 0) d.Parts["vis"] = visItems;
        foreach (var (name, list) in d.Parts) f.Parts[name] = (Norm.Sha(string.Join("\n", list), 16), list.Count, list.Count <= 40 ? list.Select(x => Norm.Sha(x, 6)).ToArray() : []);
        return f;
    }

    /// <summary>Reads back what ToJson wrote. The reading of a document happens in a process of its own, and this is how its answer comes home.</summary>
    public static DocPrint FromJson(JsonObject o)
    {
        string S(string k) => (string)o[k]!;
        if (S("norm") != "nfc-ws-1") throw new FormatException();
        var f = new DocPrint { Type = S("type"), TextSha = S("text_sha256"), VisSha = S("vis_sha256"), BodySha = S("body_sha256"), TypoSha = S("typo_sha256"), Chars = (int)o["chars"]!, Words = (int)o["words"]!, Mh = Norm.MhParse(S("mh")) };
        foreach (var s in o["secs"]!.AsArray()) f.Secs.Add(((string)s!["n"]!, (string)s["k"]!, (string)s["h"]!, ((string)s["p"]!).Split(',', StringSplitOptions.RemoveEmptyEntries)));
        foreach (var c in o["counters"]!.AsObject()) f.Counters[c.Key] = (int)c.Value!;
        foreach (var p in o["parts"]!.AsObject()) f.Parts[p.Key] = ((string)p.Value!["h"]!, (int)p.Value["n"]!, ((string?)p.Value["i"] ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries));
        if (o["pics"] is JsonArray pics)
            foreach (var p in pics) { f.Pics.Add(((string)p!["d"]!, (string)p["g"]!)); if (p["f"] is { } fine) f.Fine.Add(Convert.FromHexString((string)fine!)); }
        return f;
    }

    public JsonObject ToJson()
    {
        var secs = new JsonArray();
        foreach (var s in Secs) secs.Add(new JsonObject { ["n"] = s.Name, ["k"] = s.Kind, ["h"] = s.H, ["p"] = string.Join(',', s.Ph) });
        var counters = new JsonObject(); foreach (var kv in Counters.OrderBy(k => k.Key, StringComparer.Ordinal)) counters[kv.Key] = kv.Value;
        var parts = new JsonObject();
        foreach (var kv in Parts) { var po = new JsonObject { ["h"] = kv.Value.H, ["n"] = kv.Value.N }; if (kv.Value.N <= 40) po["i"] = string.Join(',', kv.Value.Items); parts[kv.Key] = po; }
        var o = new JsonObject
        {
            ["type"] = Type, ["norm"] = "nfc-ws-1", ["text_sha256"] = TextSha, ["vis_sha256"] = VisSha, ["body_sha256"] = BodySha, ["typo_sha256"] = TypoSha,
            ["chars"] = Chars, ["words"] = Words, ["secs"] = secs, ["mh"] = Norm.MhHex(Mh), ["counters"] = counters, ["parts"] = parts
        };
        if (Pics.Count > 0)
        {
            var pics = new JsonArray();
            for (int i = 0; i < Pics.Count; i++) { var po = new JsonObject { ["d"] = Pics[i].Dh, ["g"] = Pics[i].Grid }; if (i < Fine.Count) po["f"] = Convert.ToHexString(Fine[i]).ToLowerInvariant(); pics.Add(po); }
            o["pics"] = pics;
        }
        return o;
    }
}
