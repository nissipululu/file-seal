// Reads the words and the other parts of a Word or Excel file. The files come from strangers, so everything has a limit:
// the number of parts, the size of each part once unpacked, the size of all of them together, and how deep the XML may nest.
// No DTD is ever read, so a file cannot make this computer expand or fetch anything.
using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Xml;
using System.Xml.Linq;
namespace SonsetSeal.Content;

/// <summary>The file cannot be read as the kind of document it says it is, or it is over a limit.</summary>
internal sealed class CannotReadException(string message) : Exception(message);

/// <summary>A zip package (docx, xlsx) read with limits.</summary>
internal sealed class Package : IDisposable
{
    public const int MaxEntries = 20_000, MaxDepth = 200;
    public const long MaxPart = 64L << 20, MaxTotal = 192L << 20;
    private readonly FileStream _file;
    private readonly ZipArchive _zip;
    private readonly Dictionary<string, ZipArchiveEntry> _byName = new(StringComparer.Ordinal);
    private long _total;
    public IReadOnlyList<ZipArchiveEntry> Entries { get; }

    /// <param name="length">How many of the file's first bytes are the document (a seal block may follow them).</param>
    public Package(string path, long length)
    {
        _file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            _zip = new ZipArchive(length == _file.Length ? _file : new Prefix(_file, length), ZipArchiveMode.Read);
            if (_zip.Entries.Count > MaxEntries) throw new CannotReadException("The file has too many parts inside.");
            foreach (var e in _zip.Entries)
                if (!_byName.TryAdd(e.FullName, e)) throw new CannotReadException("The file holds two parts with the same name, so programs may not agree on what it says.");
            Entries = _zip.Entries;
        }
        catch { _zip?.Dispose(); _file.Dispose(); throw; }
    }

    public byte[]? Read(string name)
    {
        if (!_byName.TryGetValue(name, out var e)) return null;
        using var s = e.Open();
        using var ms = new MemoryStream();
        var buffer = new byte[81920];
        int n;
        while ((n = s.Read(buffer, 0, buffer.Length)) > 0)
        {
            _total += n;
            if (ms.Length + n > MaxPart || _total > MaxTotal) throw new CannotReadException("The file unpacks to more than this check will read.");
            ms.Write(buffer, 0, n);
        }
        return ms.ToArray();
    }

    private readonly Dictionary<string, string?> _sha = new(StringComparer.Ordinal);
    /// <summary>The start of a part's hash. Read once however often the document uses it.</summary>
    public string? ShaOf(string name)
    {
        if (!_sha.TryGetValue(name, out var h)) _sha[name] = h = Read(name) is { } b ? Norm.Sha(b, 16) : null;
        return h;
    }

    public XDocument? Xml(string name)
    {
        var bytes = Read(name);
        if (bytes == null) return null;
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaxPart };
        using (var look = XmlReader.Create(new MemoryStream(bytes), settings))
            while (look.Read()) if (look.Depth > MaxDepth) throw new CannotReadException("The file nests its parts deeper than any real document does.");
        using var r = XmlReader.Create(new MemoryStream(bytes), settings);
        return XDocument.Load(r, LoadOptions.PreserveWhitespace);
    }

    public void Dispose() { _zip.Dispose(); _file.Dispose(); }

    /// <summary>The first bytes of a file as a stream of their own, so the seal block at the end is never taken for part of the zip.</summary>
    private sealed class Prefix(Stream inner, long length) : Stream
    {
        private long _at;
        public override bool CanRead => true; public override bool CanSeek => true; public override bool CanWrite => false; public override long Length => length;
        public override long Position { get => _at; set => _at = value; }
        public override int Read(byte[] b, int o, int c) { var n = (int)Math.Min(c, Math.Max(0, length - _at)); if (n == 0) return 0; inner.Position = _at; n = inner.Read(b, o, n); _at += n; return n; }
        public override long Seek(long o, SeekOrigin w) => _at = w switch { SeekOrigin.Begin => o, SeekOrigin.Current => _at + o, _ => length + o };
        public override void Flush() { }
        public override void SetLength(long v) => throw new NotSupportedException();
        public override void Write(byte[] b, int o, int c) => throw new NotSupportedException();
    }
}

internal sealed class Sec
{
    public string Name = ""; public string Kind = "body";
    public List<string> Paras = new();
    public List<string> Flags = new();   // parallel to Paras: visibility flags of the runs in that paragraph ("" = nothing flagged)
    public string Text(NM m = NM.Strict) => Norm.Apply(string.Join(' ', Paras), m);
}

internal sealed class DocData
{
    public string Type = "";            // pdf | docx | xlsx | txt
    public List<Sec> Secs = new();
    public List<byte[]> Pics = new();   // PDF only: PW x PH grey renders
    public List<byte[]> PicsFine = new();
    public Dictionary<string, int> Counters = new();
    public SortedDictionary<string, List<string>> Parts = new(StringComparer.Ordinal);   // v4: items of every part that the text hash cannot see
    public string Note = "";
        public void Add(string part, string item) { if (!Parts.TryGetValue(part, out var l)) Parts[part] = l = new(); l.Add(item); }
}

internal static class Office
{
    static readonly XNamespace W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
    static readonly XNamespace MC = "http://schemas.openxmlformats.org/markup-compatibility/2006";
    static readonly XNamespace A = "http://schemas.openxmlformats.org/drawingml/2006/main";
    static readonly XNamespace M = "http://schemas.openxmlformats.org/officeDocument/2006/math";
    static readonly XNamespace S = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    static readonly XNamespace R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    static readonly XNamespace PR = "http://schemas.openxmlformats.org/package/2006/relationships";
    static readonly XNamespace V = "urn:schemas-microsoft-com:vml";
    static readonly XNamespace DC = "http://purl.org/dc/elements/1.1/";
    static readonly XNamespace CP = "http://schemas.openxmlformats.org/package/2006/metadata/core-properties";

    // ------------------------------------------------------------------ docx
    static XDocument? Part(Package z, string name) => z.Xml(name);
    static byte[]? Bytes(Package z, string name) => z.Read(name);

    sealed class RP { public bool? Vanish; public int? Sz; public string? Color; public string? Shd; public string? Hl; public int? Scale; public RP Clone() => (RP)MemberwiseClone(); }
    sealed class Styles
    {
        readonly Dictionary<string, XElement> by = new(); readonly RP def = new(); string? defP;
        public Styles(XDocument? x)
        {
            if (x == null) return;
            foreach (var s in x.Root!.Elements(W + "style")) { var id = (string?)s.Attribute(W + "styleId"); if (id != null) by[id] = s; if ((string?)s.Attribute(W + "type") == "paragraph" && (string?)s.Attribute(W + "default") is "1" or "true" && id != null) defP = id; }
            Apply(def, x.Root.Element(W + "docDefaults")?.Element(W + "rPrDefault")?.Element(W + "rPr"));
        }
        static bool On(XElement e) { var v = (string?)e.Attribute(W + "val"); return !(v is "0" or "false" or "off"); }
        public static void Apply(RP t, XElement? rPr)
        {
            if (rPr == null) return;
            foreach (var c in rPr.Elements())
            {
                if (c.Name == W + "vanish") t.Vanish = On(c);
                else if (c.Name == W + "sz" && int.TryParse((string?)c.Attribute(W + "val"), out var sz)) t.Sz = sz;
                else if (c.Name == W + "color") t.Color = (string?)c.Attribute(W + "val");
                else if (c.Name == W + "shd") { var f = (string?)c.Attribute(W + "fill"); if (f != null && f != "auto") t.Shd = f; }
                else if (c.Name == W + "highlight") { var h = (string?)c.Attribute(W + "val"); t.Hl = h == "none" ? null : h; }
                else if (c.Name == W + "w" && int.TryParse((string?)c.Attribute(W + "val"), out var sc)) t.Scale = sc;
            }
        }
        readonly Dictionary<string, List<XElement>> chains = new(); readonly Dictionary<(string?, string?), RP> styled = new();
        List<XElement> ChainOf(string? id)
        {
            if (id == null) return [];
            if (chains.TryGetValue(id, out var l)) return l;
            l = []; var seen = new HashSet<string>(); var at = id;
            while (at != null && by.TryGetValue(at, out var s) && seen.Add(at))
            {
                l.Add(s); at = (string?)s.Element(W + "basedOn")?.Attribute(W + "val");
                if (l.Count > 100) throw new CannotReadException("The styles in the file build on each other deeper than in any real document.");
            }
            l.Reverse(); return chains[id] = l;
        }
        public RP Effective(string? pStyle, string? rStyle, XElement? direct)
        {
            if (!styled.TryGetValue((pStyle, rStyle), out var known))
            {
                known = def.Clone();
                foreach (var s in ChainOf(pStyle ?? defP)) Apply(known, s.Element(W + "rPr"));
                foreach (var s in ChainOf(rStyle)) Apply(known, s.Element(W + "rPr"));
                styled[(pStyle, rStyle)] = known;
            }
            var t = known.Clone(); Apply(t, direct); return t;
        }
        public string? ParaShd(string? pStyle) { string? f = null; foreach (var s in ChainOf(pStyle ?? defP)) { var v = (string?)s.Element(W + "pPr")?.Element(W + "shd")?.Attribute(W + "fill"); if (v != null && v != "auto") f = v; } return f; }
    }
    static readonly Dictionary<string, string> HlMap = new() { ["yellow"] = "FFFF00", ["green"] = "00FF00", ["cyan"] = "00FFFF", ["magenta"] = "FF00FF", ["blue"] = "0000FF", ["red"] = "FF0000", ["darkBlue"] = "000080", ["darkCyan"] = "008080", ["darkGreen"] = "008000", ["darkMagenta"] = "800080", ["darkRed"] = "800000", ["darkYellow"] = "808000", ["darkGray"] = "808080", ["lightGray"] = "C0C0C0", ["black"] = "000000", ["white"] = "FFFFFF" };
    static double Lum(string hex) { if (hex.Length != 6) return 0; double Ch(int i) { var v = Convert.ToInt32(hex.Substring(i, 2), 16) / 255.0; return v <= 0.03928 ? v / 12.92 : Math.Pow((v + 0.055) / 1.055, 2.4); } return 0.2126 * Ch(0) + 0.7152 * Ch(2) + 0.0722 * Ch(4); }
    static double Contrast(string a, string b) { var la = Lum(a); var lb = Lum(b); return (Math.Max(la, lb) + 0.05) / (Math.Min(la, lb) + 0.05); }

    sealed class Ctx
    {
        public Dictionary<string, int> C = new();
        public void Inc(string k, int n = 1) => C[k] = C.GetValueOrDefault(k) + n;
        public Styles St = new(null); public Dictionary<string, (string target, string type, bool ext)> Rels = new(); public string PartName = "word/document.xml";
        public XElement? CurP; public string? CellShd; public string PageBg = "FFFFFF";
        public List<string> HfFields = new(), Fields = new(), Links = new(), DelText = new(), Alt = new(), Sdt = new(), Tables = new();
        public List<(string rid, string part, string kind)> ImgRefs = new();
        public SortedDictionary<string, StringBuilder> FlagBuf = new(StringComparer.Ordinal);
        public Dictionary<string, (string target, string type, bool ext)> RelsOf(string part) => Rels;
    }

    static string Ws(string s) => Norm.Apply(s, NM.Strict);

    static void Walk(XElement e, StringBuilder sb, Ctx c)
    {
        foreach (var n in e.Nodes())
        {
            if (n is not XElement x) continue;
            var ln = x.Name;
            if (ln == W + "t") sb.Append(x.Value);
            else if (ln == W + "tab" || ln == W + "ptab") sb.Append('\t');
            else if (ln == W + "br" || ln == W + "cr") sb.Append('\n');
            else if (ln == W + "noBreakHyphen") sb.Append('-');
            else if (ln == W + "delText") { c.Inc("del_chars", x.Value.Length); c.DelText.Add(Ws(x.Value)); }
            else if (ln == W + "instrText") { c.Fields.Add(Ws(x.Value)); }
            else if (ln == MC + "Fallback") { { var t = new StringBuilder(); WalkAlt(x, t); var s = Ws(t.ToString()); if (s.Length > 0) c.Alt.Add(s); } }
            else if (ln == W + "vanish") c.Inc("hidden");
            else if (ln == W + "del") { c.Inc("del"); Walk(x, sb, c); }
            else if (ln == W + "ins") { c.Inc("ins"); Walk(x, sb, c); }
            else if (ln == A + "blip") { c.Inc("images"); { var id = (string?)x.Attribute(R + "embed") ?? (string?)x.Attribute(R + "link"); if (id != null) c.ImgRefs.Add((id, c.PartName, "blip")); } }
            else if (ln == V + "imagedata") { c.Inc("images"); { var id = (string?)x.Attribute(R + "id"); if (id != null) c.ImgRefs.Add((id, c.PartName, "vml")); } }
            else if (ln == M + "t") sb.Append(x.Value);
            else if (ln == A + "t") sb.Append(x.Value);
            else if (ln == W + "sym") sb.Append($"[sym {(string?)x.Attribute(W + "font")} {(string?)x.Attribute(W + "char")}]");
            else if (ln == W + "fldSimple") { c.Fields.Add(Ws((string?)x.Attribute(W + "instr") ?? "")); Walk(x, sb, c); }
            else if (ln == W + "hyperlink")
            {
                int start = sb.Length; Walk(x, sb, c);
                var rid = (string?)x.Attribute(R + "id"); var anchor = (string?)x.Attribute(W + "anchor");
                var target = rid != null && c.Rels.TryGetValue(rid, out var rel) ? rel.target : anchor != null ? "#" + anchor : "?";
                c.Links.Add(Ws(sb.ToString(start, sb.Length - start)) + " -> " + target);
            }
            else if (ln == A + "hlinkClick") { var rid = (string?)x.Attribute(R + "id"); if (rid != null && c.Rels.TryGetValue(rid, out var rel)) c.Links.Add("picture -> " + rel.target); }
            else if (ln == W + "sdt") { SdtProps(x, c); Walk(x, sb, c); }
            else if (ln == W + "p") WalkPara(x, sb, c);
            else if (ln == W + "r") WalkRun(x, sb, c);
            else Walk(x, sb, c);
        }
    }
    static void WalkAlt(XElement e, StringBuilder sb) { foreach (var t in e.Descendants()) if (t.Name == W + "t") sb.Append(t.Value).Append(' '); }
    static void SdtProps(XElement sdt, Ctx c)
    {
        var pr = sdt.Element(W + "sdtPr"); if (pr == null) return;
        var items = new List<string> { (string?)pr.Element(W + "alias")?.Attribute(W + "val") ?? "", (string?)pr.Element(W + "tag")?.Attribute(W + "val") ?? "" };
        var db = pr.Element(W + "dataBinding"); if (db != null) items.Add("bind " + (string?)db.Attribute(W + "xpath") + " " + (string?)db.Attribute(W + "storeItemID"));
        if (pr.Element(W + "showingPlcHdr") != null) items.Add("placeholder");
        foreach (var li in pr.Descendants(W + "listItem")) items.Add("item " + (string?)li.Attribute(W + "displayText") + "=" + (string?)li.Attribute(W + "value"));
        c.Sdt.Add(string.Join("|", items));
    }
    static void WalkPara(XElement p, StringBuilder sb, Ctx c)
    {
        var save = c.CurP; c.CurP = p; Walk(p, sb, c); c.CurP = save;
    }
    static void WalkRun(XElement r, StringBuilder sb, Ctx c)
    {
        int start = sb.Length; Walk(r, sb, c);
        var txt = sb.ToString(start, sb.Length - start); if (txt.Trim().Length == 0) return;
        var rpr = r.Element(W + "rPr"); var rStyle = (string?)rpr?.Element(W + "rStyle")?.Attribute(W + "val");
        var ppr = c.CurP?.Element(W + "pPr"); var pStyle = (string?)ppr?.Element(W + "pStyle")?.Attribute(W + "val");
        var rp = c.St.Effective(pStyle, rStyle, rpr);
        var flags = new StringBuilder();
        if (rp.Vanish == true) flags.Append('H');
        if (rp.Sz is int sz && sz < 8) flags.Append('T');
        if (rp.Scale is int sc && sc < 30) flags.Append('S');
        string fg = rp.Color == null || rp.Color == "auto" ? "000000" : rp.Color.ToUpperInvariant();
        string bg = rp.Shd?.ToUpperInvariant() ?? (rp.Hl != null && HlMap.TryGetValue(rp.Hl, out var hc) ? hc : null) ?? (string?)ppr?.Element(W + "shd")?.Attribute(W + "fill") ?? c.St.ParaShd(pStyle) ?? c.CellShd ?? c.PageBg;
        if (bg == "auto") bg = c.PageBg;
        if (fg.Length == 6 && bg.Length == 6 && Contrast(fg, bg.ToUpperInvariant()) < 1.3) flags.Append('C');
        if (flags.Length == 0) return;
        var f = new string(flags.ToString().OrderBy(ch => ch).ToArray());
        if (!c.FlagBuf.TryGetValue(f, out var b)) c.FlagBuf[f] = b = new StringBuilder();
        b.Append(Ws(txt)).Append(' ');
    }
    static string FlagSig(Ctx c) { var s = string.Join(";", c.FlagBuf.Select(kv => kv.Key + ":" + Norm.Sha(kv.Value.ToString().Trim(), 8))); c.FlagBuf.Clear(); return s; }

    static string ParaText(XElement p, Ctx c, out string flags) { var sb = new StringBuilder(); c.FlagBuf.Clear(); WalkPara(p, sb, c); flags = FlagSig(c); return sb.ToString(); }

    static void Block(XElement parent, List<string> outp, List<string> flg, Ctx c)
    {
        foreach (var e in parent.Elements())
        {
            if (e.Name == W + "p") { outp.Add(ParaText(e, c, out var f)); flg.Add(f); }
            else if (e.Name == W + "tbl")
                foreach (var tr in e.Elements(W + "tr"))
                {
                    var cells = new List<string>(); var rowFlags = new List<string>();
                    foreach (var tc in tr.Elements(W + "tc"))
                    {
                        var saveShd = c.CellShd; var fill = (string?)tc.Element(W + "tcPr")?.Element(W + "shd")?.Attribute(W + "fill"); if (fill != null && fill != "auto") c.CellShd = fill.ToUpperInvariant();
                        var inner = new List<string>(); var innerF = new List<string>(); Block(tc, inner, innerF, c); c.CellShd = saveShd;
                        cells.Add(string.Join(' ', inner)); rowFlags.AddRange(innerF.Where(x => x.Length > 0));
                    }
                    outp.Add(string.Join('\t', cells)); flg.Add(string.Join(";", rowFlags));
                    if (cells.Any(x => Ws(x).Length == 0)) c.Tables.Add($"t{c.Tables.Count}:" + string.Concat(cells.Select(x => Ws(x).Length == 0 ? "0" : "1")));
                }
            else if (e.Name == W + "sdt") { SdtProps(e, c); var content = e.Element(W + "sdtContent"); if (content != null) Block(content, outp, flg, c); }
            else if (e.Name == W + "body" || e.Name == W + "hdr" || e.Name == W + "ftr") Block(e, outp, flg, c);
        }
    }

    static Dictionary<string, (string target, string type, bool ext)> Rels(Package z, string part)
    {
        var dir = part.Contains('/') ? part[..part.LastIndexOf('/')] : ""; var file = part[(part.LastIndexOf('/') + 1)..];
        var rp = (dir.Length > 0 ? dir + "/" : "") + "_rels/" + file + ".rels";
        var res = new Dictionary<string, (string, string, bool)>(); var x = Part(z, rp); if (x == null) return res;
        foreach (var r in x.Root!.Elements(PR + "Relationship"))
        {
            var id = (string?)r.Attribute("Id") ?? ""; var t = (string?)r.Attribute("Target") ?? ""; var ty = (string?)r.Attribute("Type") ?? ""; var ext = ((string?)r.Attribute("TargetMode")) == "External";
            res[id] = (ext ? t : Resolve(dir, t), ty[(ty.LastIndexOf('/') + 1)..], ext);
        }
        return res;
    }
    static string Resolve(string dir, string target)
    {
        if (target.StartsWith('/')) return target[1..];
        var parts = new List<string>(dir.Split('/', StringSplitOptions.RemoveEmptyEntries));
        foreach (var seg in target.Split('/')) { if (seg == "..") { if (parts.Count > 0) parts.RemoveAt(parts.Count - 1); } else if (seg != "." && seg.Length > 0) parts.Add(seg); }
        return string.Join('/', parts);
    }

    internal static DocData LoadDocx(string path, long length)
    {
        using var z = new Package(path, length);
        var d = new DocData { Type = "docx" }; var c = new Ctx();
        var main = Part(z, "word/document.xml") ?? throw new InvalidDataException("no word/document.xml");
        
        {
            c.St = new Styles(Part(z, "word/styles.xml"));
            var bgc = (string?)main.Root!.Element(W + "background")?.Attribute(W + "color"); if (bgc != null && bgc != "auto") c.PageBg = bgc.ToUpperInvariant();
        }
        void AddSec(Sec s, List<string> paras, List<string> flags) { s.Paras.AddRange(paras); s.Flags.AddRange(flags); }
        c.PartName = "word/document.xml"; c.Rels = Rels(z, c.PartName);
        var body = new Sec { Name = "body", Kind = "body" };
        { var pl = new List<string>(); var fl = new List<string>(); Block(main.Root!.Element(W + "body")!, pl, fl, c); AddSec(body, pl, fl); }
        d.Secs.Add(body);
        foreach (var (prefix, kind) in new[] { ("word/header", "header"), ("word/footer", "footer") })
        {
            var names = z.Entries.Select(e => e.FullName).Where(n => n.StartsWith(prefix, StringComparison.Ordinal) && n.EndsWith(".xml", StringComparison.Ordinal)).OrderBy(n => n, StringComparer.Ordinal).ToList();
            if (names.Count == 0) continue;
            var s = new Sec { Name = kind, Kind = kind };
            foreach (var n in names) { var x = Part(z, n)!; c.PartName = n; c.Rels = Rels(z, n); var pl = new List<string>(); var fl = new List<string>(); int f0 = c.Fields.Count; Block(x.Root!, pl, fl, c); if (c.Fields.Count > f0) { c.HfFields.AddRange(c.Fields.Skip(f0)); c.Fields.RemoveRange(f0, c.Fields.Count - f0); } AddSec(s, pl, fl); }
            d.Secs.Add(s);
        }
        var notes = new Sec { Name = "notes", Kind = "notes" };
        foreach (var n in new[] { "word/footnotes.xml", "word/endnotes.xml" })
        {
            var x = Part(z, n); if (x == null) continue; c.PartName = n; c.Rels = Rels(z, n);
            foreach (var note in x.Root!.Elements().Where(e => e.Attribute(W + "type") == null)) { var pl = new List<string>(); var fl = new List<string>(); Block(note, pl, fl, c); AddSec(notes, pl, fl); }
        }
        if (notes.Paras.Count > 0) d.Secs.Add(notes);
        var cm = Part(z, "word/comments.xml");
        if (cm != null) { c.PartName = "word/comments.xml"; c.Rels = Rels(z, c.PartName); var s = new Sec { Name = "comments", Kind = "comments" }; foreach (var cmt in cm.Root!.Elements(W + "comment")) { var pl = new List<string>(); var fl = new List<string>(); Block(cmt, pl, fl, c); AddSec(s, pl, fl); } c.Inc("comments", cm.Root!.Elements(W + "comment").Count()); if (s.Paras.Count > 0) d.Secs.Add(s); }
        foreach (var e in z.Entries) if (e.FullName.StartsWith("word/media/", StringComparison.Ordinal) && !e.FullName.EndsWith("/")) c.Inc("media_files");
        foreach (var e in z.Entries) if (e.FullName.EndsWith(".bin", StringComparison.Ordinal) && e.FullName.Contains("vba", StringComparison.OrdinalIgnoreCase)) c.Inc("macros");
        d.Counters = c.C.ToDictionary(k => k.Key, k => k.Value);
        DocxParts(z, d, c);
        return d;
    }

    static void DocxParts(Package z, DocData d, Ctx c)
    {
        foreach (var f in c.Fields.Where(f => f.Length > 0)) d.Add("fields", f);
        foreach (var f in c.HfFields.Where(f => f.Length > 0)) d.Add("hffields", f);
        foreach (var l in c.Links) d.Add("links", l);
        foreach (var a in c.Alt) d.Add("alt", a);
        foreach (var t in c.DelText.Where(t => t.Length > 0)) d.Add("deltext", t);
        foreach (var s in c.Sdt) d.Add("sdt", s);
        foreach (var t in c.Tables) d.Add("tables", t);
        // pictures: the bytes of every referenced image part, in the order of reference
        var known = new Dictionary<string, Dictionary<string, (string target, string type, bool ext)>>(StringComparer.Ordinal);
        foreach (var (rid, part, kind) in c.ImgRefs)
        {
            if (!known.TryGetValue(part, out var rels)) known[part] = rels = Rels(z, part);
            if (!rels.TryGetValue(rid, out var rel)) { d.Add("images", "missing " + rid); continue; }
            if (rel.ext) { d.Add("images", "external " + rel.target); continue; }
            d.Add("images", z.ShaOf(rel.target) ?? "missing " + rel.target);
        }
        // other external relationships (attached template, linked objects) and all hyperlinks that no run uses
        foreach (var e in z.Entries.Where(e => e.FullName.EndsWith(".rels", StringComparison.Ordinal)).OrderBy(e => e.FullName, StringComparer.Ordinal))
        {
            var x = Part(z, e.FullName); if (x == null) continue;
            foreach (var r in x.Root!.Elements(PR + "Relationship"))
                if ((string?)r.Attribute("TargetMode") == "External" && !((string?)r.Attribute("Type") ?? "").EndsWith("/hyperlink", StringComparison.Ordinal) && !((string?)r.Attribute("Type") ?? "").EndsWith("/image", StringComparison.Ordinal))
                    d.Add("extrels", ((string?)r.Attribute("Type") ?? "").Split('/').Last() + " -> " + (string?)r.Attribute("Target"));
        }
        // properties that a reader sees: title, author, subject, keywords, description, plus custom properties
        var core = Part(z, "docProps/core.xml");
        if (core != null)
            foreach (var (nm, el) in new[] { ("title", DC + "title"), ("author", DC + "creator"), ("subject", DC + "subject"), ("keywords", CP + "keywords"), ("description", DC + "description") })
            { var v = Ws(core.Root!.Element(el)?.Value ?? ""); if (v.Length > 0) d.Add(nm, v); }
        var cu = Part(z, "docProps/custom.xml");
        if (cu != null) foreach (var p in cu.Root!.Elements().OrderBy(p => (string?)p.Attribute("name"), StringComparer.Ordinal)) d.Add("customprops", (string?)p.Attribute("name") + "=" + Ws(p.Value));
        // content control data stores, charts and embedded objects
        foreach (var e in z.Entries.Where(e => e.FullName.StartsWith("customXml/item", StringComparison.Ordinal) && e.FullName.EndsWith(".xml", StringComparison.Ordinal) && !e.FullName.Contains("Props")).OrderBy(e => e.FullName, StringComparer.Ordinal))
        { var x = Part(z, e.FullName); if (x != null) d.Add("customxml", Norm.Sha(string.Concat(x.Root!.DescendantsAndSelf().Select(n => n.Name.LocalName + "=" + string.Concat(n.Nodes().OfType<XText>().Select(t => t.Value.Trim())) + ";")), 12)); }
        foreach (var e in z.Entries.Where(e => e.FullName.StartsWith("word/charts/chart", StringComparison.Ordinal) && e.FullName.EndsWith(".xml", StringComparison.Ordinal)).OrderBy(e => e.FullName, StringComparer.Ordinal))
        { var x = Part(z, e.FullName); if (x != null) d.Add("charts", Norm.Sha(string.Concat(x.Root!.Descendants().Where(n => n.Name.LocalName is "v" or "f" or "t").Select(n => n.Value + ";")), 12)); }
        foreach (var e in z.Entries.Where(e => e.FullName.StartsWith("word/embeddings/", StringComparison.Ordinal) && !e.FullName.EndsWith("/")).OrderBy(e => e.FullName, StringComparer.Ordinal))
        { var b = Bytes(z, e.FullName); if (b != null) d.Add("embeddings", Norm.Sha(b, 12)); }
    }

    // ------------------------------------------------------------------ xlsx
    public static string CanonNum(string v)
    {
        if (double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out var x)) return x.ToString("G15", CultureInfo.InvariantCulture);
        return v;
    }
    internal static DocData LoadXlsx(string path, long length)
    {
        using var z = new Package(path, length);
        var d = new DocData { Type = "xlsx" }; var c = new Ctx();
        var shared = new List<string>();
        var ss = Part(z, "xl/sharedStrings.xml");
        if (ss != null) foreach (var si in ss.Root!.Elements(S + "si")) shared.Add(string.Concat(si.Descendants(S + "t").Where(t => t.Ancestors(S + "rPh").Count() == 0).Select(t => t.Value)));
        var wb = Part(z, "xl/workbook.xml") ?? throw new InvalidDataException("no workbook");
        var rels = Part(z, "xl/_rels/workbook.xml.rels")!;
        var map = rels.Root!.Elements().ToDictionary(e => (string)e.Attribute("Id")!, e => (string)e.Attribute("Target")!);
        // number formats by cell style index
        var fmtOfXf = new List<string>(); var sty = Part(z, "xl/styles.xml");
        if (sty != null)
        {
            var custom = sty.Root!.Element(S + "numFmts")?.Elements(S + "numFmt").ToDictionary(e => (string)e.Attribute("numFmtId")!, e => (string)e.Attribute("formatCode")!) ?? new();
            foreach (var xf in sty.Root.Element(S + "cellXfs")?.Elements(S + "xf") ?? []) { var id = (string?)xf.Attribute("numFmtId") ?? "0"; fmtOfXf.Add(custom.TryGetValue(id, out var code) ? code : id == "0" ? "General" : "builtin" + id); }
        }
        
        {
            var wp = wb.Root!.Element(S + "workbookPr"); var cpr = wb.Root.Element(S + "calcPr");
            var wbp = $"date1904={(string?)wp?.Attribute("date1904") ?? "0"} calcMode={(string?)cpr?.Attribute("calcMode") ?? "auto"} fullCalcOnLoad={(string?)cpr?.Attribute("fullCalcOnLoad") ?? "0"} iterate={(string?)cpr?.Attribute("iterate") ?? "0"}";
            if (wbp != "date1904=0 calcMode=auto fullCalcOnLoad=0 iterate=0") d.Add("wbprops", wbp);
            foreach (var dn in wb.Root.Element(S + "definedNames")?.Elements(S + "definedName") ?? []) d.Add("names", (string?)dn.Attribute("name") + "=" + dn.Value + ((string?)dn.Attribute("hidden") == "1" ? " hidden" : ""));
        }
        foreach (var sh in wb.Root!.Element(S + "sheets")!.Elements(S + "sheet"))
        {
            var name = (string)sh.Attribute("name")!; var rid = (string)sh.Attribute(R + "id")!; var state = (string?)sh.Attribute("state") ?? "visible";
            if (state is "hidden" or "veryHidden") c.Inc("hidden_sheets");
            d.Add("sheets", name + ":" + (state == "veryHidden" ? "hidden" : state));
            var target = map[rid]; var full = target.StartsWith('/') ? target[1..] : "xl/" + target;
            var x = Part(z, full) ?? throw new InvalidDataException("sheet missing");
            var sec = new Sec { Name = "sheet:" + name, Kind = "sheet" };
            foreach (var row in x.Root!.Descendants(S + "row"))
            {
                var cells = new List<string>();
                if (((string?)row.Attribute("hidden")) is "1" or "true") d.Add("hiddenrows", name + " row " + (string?)row.Attribute("r"));
                foreach (var cell in row.Elements(S + "c"))
                {
                    var t = (string?)cell.Attribute("t"); var r = (string?)cell.Attribute("r") ?? "?";
                    var v = cell.Element(S + "v")?.Value; var f = cell.Element(S + "f")?.Value;
                    string val;
                    if (t == "s") val = v != null ? shared[int.Parse(v)] : "";
                    else if (t == "inlineStr") val = string.Concat(cell.Element(S + "is")?.Descendants(S + "t").Select(q => q.Value) ?? []);
                    else if (t == "b") val = v == "1" ? "TRUE" : "FALSE";
                    else if (t is "str" or "e") val = v ?? "";
                    else val = v == null ? "" : CanonNum(v);
                    if (f != null && f.Length > 0) val += " {=" + f + "}";
                    if (val.Length == 0) continue;
                    cells.Add(r + "=" + val);
                    
                    {
                        if (f != null && f.Length > 0) d.Add("formulas", name + "!" + r + "=" + f);
                        d.Add("values", name + "!" + r + "=" + (t == "s" ? shared[int.Parse(v!)] : t == "inlineStr" ? val : CanonNum(v ?? "")));
                        if (int.TryParse((string?)cell.Attribute("s"), out var si) && si < fmtOfXf.Count && fmtOfXf[si] != "General") d.Add("numfmt", name + "!" + r + "=" + fmtOfXf[si]);
                    }
                }
                if (cells.Count > 0) sec.Paras.Add(name + "! " + string.Join(' ', cells));
                if (cells.Count > 0) sec.Flags.Add("");
            }
            
            {
                foreach (var col in x.Root.Element(S + "cols")?.Elements(S + "col") ?? []) if (((string?)col.Attribute("hidden")) is "1" or "true") d.Add("hiddenrows", name + " col " + (string?)col.Attribute("min") + "-" + (string?)col.Attribute("max"));
                foreach (var cf in x.Root.Elements(S + "conditionalFormatting")) d.Add("condfmt", name + ":" + Norm.Sha(cf.ToString(SaveOptions.DisableFormatting), 10));
                foreach (var dv in x.Root.Element(S + "dataValidations")?.Elements() ?? []) d.Add("validation", name + ":" + Norm.Sha(dv.ToString(SaveOptions.DisableFormatting), 10));
                foreach (var hl in x.Root.Element(S + "hyperlinks")?.Elements(S + "hyperlink") ?? [])
                {
                    var rr = (string?)hl.Attribute(R + "id"); string tgt = "";
                    if (rr != null) { var rx = Part(z, full.Replace("worksheets/", "worksheets/_rels/") + ".rels"); tgt = rx?.Root!.Elements(PR + "Relationship").FirstOrDefault(e => (string?)e.Attribute("Id") == rr)?.Attribute("Target")?.Value ?? "?"; }
                    d.Add("links", name + "!" + (string?)hl.Attribute("ref") + " -> " + (tgt.Length > 0 ? tgt : (string?)hl.Attribute("location")));
                }
            }
            d.Secs.Add(sec);
        }
        
        {
            if (sty != null) foreach (var dxf in sty.Root!.Element(S + "dxfs")?.Elements() ?? []) d.Add("dxfs", Norm.Sha(dxf.ToString(SaveOptions.DisableFormatting), 10));
            foreach (var e in z.Entries.Where(e => e.FullName.StartsWith("xl/comments", StringComparison.Ordinal) && e.FullName.EndsWith(".xml", StringComparison.Ordinal)).OrderBy(e => e.FullName, StringComparer.Ordinal)) { var x = Part(z, e.FullName); if (x != null) d.Add("xcomments", Ws(string.Concat(x.Root!.Descendants(S + "t").Select(t => t.Value + " ")))); }
            foreach (var e in z.Entries.Where(e => e.FullName.StartsWith("xl/media/", StringComparison.Ordinal) && !e.FullName.EndsWith("/")).OrderBy(e => e.FullName, StringComparer.Ordinal)) { var b = Bytes(z, e.FullName); d.Add("images", b == null ? "?" : Norm.Sha(b, 16)); }
            var core = Part(z, "docProps/core.xml");
            if (core != null) foreach (var (nm, el) in new[] { ("title", DC + "title"), ("author", DC + "creator"), ("subject", DC + "subject"), ("keywords", CP + "keywords"), ("description", DC + "description") }) { var v = Ws(core.Root!.Element(el)?.Value ?? ""); if (v.Length > 0) d.Add(nm, v); }
        }
        foreach (var e in z.Entries) if (e.FullName.StartsWith("xl/media/", StringComparison.Ordinal) && !e.FullName.EndsWith("/")) c.Inc("media_files");
        d.Counters = c.C; return d;
    }

    internal static List<string> Group(List<(string t, double y, double h, double w)> lines)
    {
        var res = new List<string>(); if (lines.Count == 0) return res;
        var gaps = new List<double>();
        for (int i = 0; i + 1 < lines.Count; i++) { var g = lines[i].y - lines[i + 1].y; if (g > 1.0) gaps.Add(g); }
        double pitch = gaps.Count == 0 ? 0 : gaps.OrderBy(x => x).ElementAt(gaps.Count / 2);
        double maxW = lines.Max(l => l.w);
        var cur = new StringBuilder(lines[0].t);
        for (int i = 1; i < lines.Count; i++)
        {
            var g = lines[i - 1].y - lines[i].y;
            bool shortPrev = lines[i - 1].w < 0.6 * maxW;
            if ((pitch > 0 && g > 1.4 * pitch) || (shortPrev && g > 1.0)) { res.Add(cur.ToString()); cur.Clear(); cur.Append(lines[i].t); }
            else cur.Append(' ').Append(lines[i].t);
        }
        res.Add(cur.ToString()); return res;
    }

}
