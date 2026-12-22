using System.Buffers.Binary;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
namespace SonsetSeal.Content;

/// <summary>What could be read of a file: a document's description, a picture, or neither with the plain reason.</summary>
internal sealed record Reading(DocPrint? Doc, Img? Picture, string? Why)
{
    public static Reading No(string why) => new(null, null, why);
}

/// <summary>
/// Turns a file into the description of its words, or into a picture. A document is read by a second copy of this program with a time limit and a
/// memory limit, so a file made to crash or hang a reader can hurt nothing. Word, Excel and plain text are read on any computer. PDF files and
/// pictures need the small helper program that ships beside this one on a Mac and uses Apple's own readers, also as a process of its own.
/// Where there is no helper the answer is that this kind cannot be read here, never a guess.
/// </summary>
internal static class ContentReader
{
    public const long MaxFile = 512L << 20, MaxText = 32L << 20, MaxDescription = 32L << 20;
    public const int MaxPixels = 120_000_000;
    internal static TimeSpan HelperTimeout = TimeSpan.FromSeconds(30);
    /// <summary>The helper for pictures and PDF files, beside this program.</summary>
    internal static string HelperPath = Path.Combine(AppContext.BaseDirectory, "sonsetseal-reader");
    /// <summary>The program that reads documents: this one, started again with the word "describe". The test program, which is not that program, names itself here.</summary>
    internal static (string Program, string[] First)? Self = FindSelf(Environment.ProcessPath, AppContext.BaseDirectory);

    /// <summary>Installed it is one file. Built from source it may be started as "dotnet sonsetseal.dll", and then the second copy is started the same way.</summary>
    internal static (string Program, string[] First)? FindSelf(string? program, string folder) => Path.GetFileNameWithoutExtension(program) switch
    {
        // A download keeps the version in its name (sonsetseal-0.5.0-macos-arm64), and a browser may add "(1)". The test program has a name of its own.
        { } name when name.StartsWith("sonsetseal", StringComparison.OrdinalIgnoreCase) && !name.StartsWith("sonsetseal-tests", StringComparison.OrdinalIgnoreCase) => (program!, []),
        "dotnet" when File.Exists(Path.Combine(folder, "sonsetseal.dll")) => (program!, [Path.Combine(folder, "sonsetseal.dll")]),
        _ => null,
    };

    private static readonly HashSet<string> TextKinds = [".txt", ".csv", ".tsv", ".md", ".json", ".log", ".yaml", ".yml"];   // not web pages or drawings: their marks would be read as words
    private static readonly HashSet<string> PictureKinds = [".jpg", ".jpeg", ".png", ".heic", ".heif", ".tif", ".tiff", ".gif", ".bmp", ".webp", ".jp2", ".avif"];

    /// <summary>pdf, docx, xlsx, picture, txt or "" from the first bytes, with the file's name only deciding between plain text and unknown.</summary>
    public static string Kind(string path)
    {
        var head = new byte[16];
        int n;
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read)) n = fs.ReadAtLeast(head, 16, throwOnEndOfStream: false);
        var b = head.AsSpan(0, n); var ext = Path.GetExtension(path).ToLowerInvariant();
        if (b.StartsWith("%PDF"u8)) return "pdf";
        if (b.StartsWith("PK"u8)) return ext is ".xlsx" or ".xlsm" ? "xlsx" : ext is ".docx" or ".docm" ? "docx" : "";
        if (b.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xD8, 0xFF]) || b.StartsWith((ReadOnlySpan<byte>)[0x89, 0x50, 0x4E, 0x47]) || b.StartsWith("GIF8"u8) || b.StartsWith("II*\0"u8) || b.StartsWith("MM\0*"u8)
            || (b.StartsWith("BM"u8) && ext == ".bmp") || (b.StartsWith("RIFF"u8) && n >= 12 && b[8..12].SequenceEqual("WEBP"u8)) || (n >= 12 && b[4..8].SequenceEqual("ftyp"u8) && PictureKinds.Contains(ext))
            || (ext == ".jp2" && n >= 8 && b[4..8].SequenceEqual("jP  "u8))) return "picture";
        return TextKinds.Contains(ext) ? "txt" : "";
    }

    /// <param name="length">How many of the file's first bytes are its content (a seal block may follow).</param>
    public static Reading Read(string path, long length)
    {
        try
        {
            if (length > MaxFile) return Reading.No("The file is too large to compare its content.");
            if (Carried(path, length) is { } inside) return inside;
            switch (Kind(path))
            {
                case "docx" or "xlsx" or "txt" or "pdf": return Ask(path, length);
                case "picture": return ReadPicture(path, length);
                default: return Reading.No(NotThisKind);
            }
        }
        catch (CannotReadException e) { return Reading.No(e.Message); }
        // A file that is damaged or made to confuse a reader simply cannot be compared. It is never a crash and never a match.
        catch (Exception e) when (e is not OutOfMemoryException) { return Reading.No("The content of this file could not be read."); }
    }

    /// <summary>
    /// A file that travels in a ZIP is read by itself, so the record is about the words and not about the wrapping, and a copy that was taken out of its ZIP
    /// is still recognised. Null when this is not such a ZIP.
    /// </summary>
    private static Reading? Carried(string path, long length)
    {
        var folder = "";
        try
        {
            string copy;
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (Carrier.Open(fs, length) is not { } inner) return null;
                if (!TextKinds.Contains(Path.GetExtension(inner.Name).ToLowerInvariant())) return Reading.No(NotThisKind);
                if (inner.Length > MaxText) return Reading.No("The file is too large to compare its content.");
                folder = Path.Combine(Path.GetTempPath(), "sonsetseal-" + Guid.NewGuid().ToString("N")); Files.MakeSecretDir(folder);
                copy = Path.Combine(folder, "file" + Path.GetExtension(inner.Name).ToLowerInvariant());
                var bytes = new byte[inner.Length]; fs.Seek(inner.From, SeekOrigin.Begin); fs.ReadExactly(bytes); File.WriteAllBytes(copy, bytes);
            }
            return Ask(copy, new FileInfo(copy).Length);
        }
        finally { try { if (folder.Length > 0) Directory.Delete(folder, true); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { } }
    }

    private const string NotThisKind = "This kind of file cannot be compared. Word, Excel, PDF, plain text and picture files can.";

    /// <summary>Starts the second copy of this program on one document and takes its answer.</summary>
    private static Reading Ask(string path, long length)
    {
        if (Self is not { } self) throw new CannotReadException("Documents cannot be compared by this program.");
        var start = new ProcessStartInfo(self.Program);
        foreach (var a in (string[])[.. self.First, "describe", Path.GetFullPath(path), length.ToString(System.Globalization.CultureInfo.InvariantCulture)]) start.ArgumentList.Add(a);
        // The rest of the program runs without language rules on purpose. Here they are needed: an accent can be stored in two ways, and both must count as the same word.
        start.Environment["DOTNET_SYSTEM_GLOBALIZATION_INVARIANT"] = "0";
        start.Environment["DOTNET_GCHeapHardLimit"] = "80000000";   // hexadecimal: 2 GB
        var answer = JsonNode.Parse(Run(start, MaxDescription, HelperTimeout + TimeSpan.FromSeconds(5)))!.AsObject();
        return answer["doc"] is JsonObject doc ? new(DocPrint.FromJson(doc), null, null) : Reading.No((string)answer["why"]!);
    }

    /// <summary>The work of the second copy: reads one document and gives its description, or the reason there is none, as one line of JSON.</summary>
    public static string Describe(string path, long length)
    {
        try
        {
            if ("e\u0301".Normalize(NormalizationForm.FormC).Length != 1) throw new CannotReadException("This computer is missing the language support that comparing words needs.");
            var d = Kind(path) switch { "docx" => Office.LoadDocx(path, length), "xlsx" => Office.LoadXlsx(path, length), "txt" => ReadText(path, length), "pdf" => ReadPdf(path, length), _ => throw new CannotReadException("This is not a document.") };
            var print = DocPrint.Of(d);
            return print.Words == 0 ? Why("The document holds no words to compare.") : new JsonObject { ["doc"] = print.ToJson() }.ToJsonString();
        }
        catch (CannotReadException e) { return Why(e.Message); }
        catch (Exception e) when (e is not OutOfMemoryException) { return Why("The content of this file could not be read."); }
        static string Why(string why) => new JsonObject { ["why"] = why }.ToJsonString();
    }

    private static DocData ReadText(string path, long length)
    {
        if (length > MaxText) throw new CannotReadException("The file is too large to compare its content.");
        var bytes = new byte[length];
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read)) fs.ReadExactly(bytes);
        string text;
        try
        {
            text = bytes.AsSpan().StartsWith((ReadOnlySpan<byte>)[0xFF, 0xFE]) ? Encoding.Unicode.GetString(bytes) : bytes.AsSpan().StartsWith((ReadOnlySpan<byte>)[0xFE, 0xFF]) ? Encoding.BigEndianUnicode.GetString(bytes)
                : new UTF8Encoding(false, true).GetString(bytes);
        }
        catch (DecoderFallbackException) { throw new CannotReadException("The text is not stored in a form this check reads (UTF 8 or UTF 16)."); }
        var d = new DocData { Type = "txt" }; var s = new Sec { Name = "body", Kind = "body" };
        foreach (var line in text.TrimStart('\uFEFF').Replace("\r\n", "\n").Replace('\r', '\n').Split('\n'))
            if (Norm.Apply(line, NM.Strict).Length > 0) { s.Paras.Add(line); s.Flags.Add(""); }
        d.Secs.Add(s);
        return d;
    }

    // ---------------------------------------------------------------------------------------------- the helper on a Mac

    private static byte[] Helper(string what, string path, long length, long maxOutput)
    {
        if (!File.Exists(HelperPath)) throw new CannotReadException("This computer's version of the program cannot compare " + (what == "pdf" ? "PDF files" : "pictures") + " yet.");
        var start = new ProcessStartInfo(HelperPath);
        foreach (var a in (string[])[what, Path.GetFullPath(path), length.ToString(System.Globalization.CultureInfo.InvariantCulture)]) start.ArgumentList.Add(a);
        return Run(start, maxOutput, HelperTimeout);
    }

    private static byte[] Run(ProcessStartInfo start, long maxOutput, TimeSpan within)
    {
        start.RedirectStandardOutput = start.RedirectStandardError = start.CreateNoWindow = true; start.UseShellExecute = false;
        using var p = Process.Start(start) ?? throw new CannotReadException("The content of this file could not be read.");
        using var gaveUp = new CancellationTokenSource(within);
        try
        {
            var errors = p.StandardError.ReadToEndAsync(gaveUp.Token);
            using var ms = new MemoryStream(); var buffer = new byte[1 << 16];
            while (true)
            {
                var n = p.StandardOutput.BaseStream.ReadAsync(buffer, gaveUp.Token).AsTask().GetAwaiter().GetResult();
                if (n == 0) break;
                if (ms.Length + n > maxOutput) throw new CannotReadException("The file holds more than this check will compare.");
                ms.Write(buffer, 0, n);
            }
            p.WaitForExitAsync(gaveUp.Token).GetAwaiter().GetResult();
            var said = errors.GetAwaiter().GetResult().Trim();
            if (p.ExitCode == 3) throw new CannotReadException(Display.Safe(said));   // the helper's own plain reason
            if (p.ExitCode != 0) throw new CannotReadException("The content of this file could not be read.");
            return ms.ToArray();
        }
        catch (OperationCanceledException) { throw new CannotReadException("The file took too long to read, so its content was not compared."); }
        finally { try { if (!p.HasExited) p.Kill(true); } catch (InvalidOperationException) { } }
    }

    private static Reading ReadPicture(string path, long length)
    {
        var raw = Helper("picture", path, length, 8 + 3L * MaxPixels);
        if (raw.Length < 8) return Reading.No("The picture could not be read.");
        int w = BinaryPrimitives.ReadInt32BigEndian(raw), h = BinaryPrimitives.ReadInt32BigEndian(raw.AsSpan(4));
        if (w < 32 || h < 32) return Reading.No("The picture is too small to compare.");
        if ((long)w * h > MaxPixels || raw.Length != 8 + 3L * w * h) return Reading.No("The picture could not be read.");
        return new(null, new Img { W = w, H = h, Rgb = raw[8..] }, null);
    }

    private static DocData ReadPdf(string path, long length)
    {
        using var doc = JsonDocument.Parse(Helper("pdf", path, length, 128L << 20));
        var d = new DocData { Type = "pdf" };
        int annots = 0, chars = 0, page = 0;
        void Count(string key, int by) { if (by != 0) d.Counters[key] = d.Counters.GetValueOrDefault(key) + by; }
        foreach (var pg in doc.RootElement.GetProperty("pages").EnumerateArray())
        {
            page++;
            var lines = pg.GetProperty("lines").EnumerateArray().Select(l => (l.GetProperty("t").GetString()!, l.GetProperty("y").GetDouble(), l.GetProperty("h").GetDouble(), l.GetProperty("w").GetDouble())).ToList();
            var ops = pg.GetProperty("ops"); Count("pdf_tr3", ops[0].GetInt32()); Count("pdf_imgs", ops[1].GetInt32());
            d.Pics.Add(Look(pg, "img", Norm.PW * Norm.PH));
            if (pg.TryGetProperty("imgf", out _)) d.PicsFine.Add(Look(pg, "imgf", DocPrint.FineW * DocPrint.FineH));
            var text = pg.GetProperty("text").GetString() ?? "";
            var s = new Sec { Name = "page " + page, Kind = "page", Paras = Office.Group(lines) };
            if (Norm.Apply(string.Join(' ', s.Paras), NM.Strict) != Norm.Apply(text, NM.Strict)) s.Paras = text.Split('\n').Where(q => q.Trim().Length > 0).ToList();
            s.Flags = s.Paras.Select(_ => "").ToList();
            chars += Norm.Apply(text, NM.Strict).Length; d.Secs.Add(s);
            foreach (var a in pg.GetProperty("alist").EnumerateArray())
            {
                annots++;
                string Of(string k) => a.GetProperty(k).GetString() ?? "";
                if (Of("sub") == "Link") d.Add("pdflinks", $"p{page}:{Of("target")}:{Norm.Sha(Norm.Apply(Of("under"), NM.Strict), 8)}");
                else if (Of("sub") == "Widget") d.Add("forms", $"{Of("field")}={Of("val")}");
                else d.Add("annots", $"p{page}:{Of("sub")}:{Norm.Sha(Norm.Apply(Of("contents"), NM.Strict), 8)}");
            }
        }
        foreach (var k in new[] { "title", "author", "subject", "keywords" })
            if (doc.RootElement.GetProperty("info").TryGetProperty(k, out var e) && Norm.Apply(e.GetString() ?? "", NM.Strict) is { Length: > 0 } v) d.Add(k, v);
        d.Counters["annots"] = annots;
        return chars < 20 ? throw new CannotReadException("This PDF holds pictures of pages and no words, as a scan does, so its text cannot be compared.") : d;

        static byte[] Look(JsonElement pg, string key, int size)
        {
            var g = Convert.FromBase64String(pg.GetProperty(key).GetString()!);
            return g.Length == size ? g : throw new InvalidDataException();
        }
    }
}
