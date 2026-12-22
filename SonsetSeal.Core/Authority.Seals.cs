using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace SonsetSeal;

/// <summary>
/// The authority's own record of which seals it had seen, and when. It is what makes "withdrawn from a day" possible: a seal counts as made before that day only
/// when this computer had seen it before that day. Nothing a department, or a thief with its computer, writes into a seal can change that.
/// </summary>
public static partial class Authority
{
    private const int MostSeals = 200_000, NotesPerPass = 200;
    internal const int MaxKept = MostSeals * 65;
    private static readonly Regex SealLine = new("^([0-9TZ:-]{20}) ([0-9a-f]{64})\\z");
    private static readonly ConcurrentDictionary<string, ConcurrentDictionary<string, string>> NotesSeen = new(StringComparer.Ordinal);

    private static string SealsDir(Home h) => Path.Combine(h.Authority, "seals");
    private static string KeptDir(Home h) => Path.Combine(h.Authority, "kept");
    internal static string KeptIn(string trustFolder, string sha) => Path.Combine(trustFolder, "Kept", sha + ".txt");

    private static List<(DateTimeOffset At, string Id)> SealsOf(Home h, string serial)
    {
        var path = Path.Combine(SealsDir(h), serial + ".txt");
        // A line cut short by a power cut is passed over: that seal is then simply noted again.
        return !File.Exists(path) ? [] : File.ReadLines(path).Select(l => SealLine.Match(l)).Where(m => m.Success).Select(m => (Time.ParseIso(m.Groups[1].Value), m.Groups[2].Value)).ToList();
    }

    /// <summary>Takes in the notes that departments left in the share. Each seal gets the time of this computer, now, the first time it is seen.</summary>
    /// <remarks>A note counts only when a certificate of this authority signed it and that certificate is not withdrawn. Anything else in the folder is passed over once and not looked at again.</remarks>
    internal static (int Added, List<string> Ignored) NoteSeals(Home h, DateTimeOffset now)
    {
        NeedCa(h);
        var ignored = new List<string>();
        if (ShareOf(h) is not { } share) return (0, ignored);
        var folder = SealNotes.Shared(share); var seen = NotesSeen.GetOrAdd(h.Root, _ => new(StringComparer.Ordinal));
        List<(string Name, string Sig, byte[]? Bytes)>? fresh;
        try
        {
            if (!Files.RunWithin(folder, () =>
                {
                    var found = new List<(string, string, byte[]?)>();
                    if (!Directory.Exists(folder)) return found;
                    foreach (var f in new DirectoryInfo(folder).EnumerateFiles("*.json").Where(f => SealNotes.NameRule.IsMatch(f.Name)))
                    {
                        var sig = $"{f.Length}:{f.LastWriteTimeUtc.Ticks}";
                        if (seen.GetValueOrDefault(f.Name) == sig) continue;
                        byte[]? bytes = null;
                        // A file that cannot be read now (it is being written) is looked at twice more, then left until it changes. So nobody can hold up the others with it.
                        try { bytes = f.LinkTarget != null || f.Length > SealNotes.MaxBytes ? [] : Files.ReadSmall(f.FullName); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
                        found.Add((f.Name, sig, bytes));
                        if (found.Count >= NotesPerPass) break;
                    }
                    return found;
                }, out fresh, TimeSpan.FromSeconds(20))) return (0, ignored);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return (0, ignored); }
        if (fresh!.Count == 0) return (0, ignored);
        return InTurn(h, () =>
        {
            using var ca = X509Certificate2.CreateFromPem(File.ReadAllText(h.CaPem));
            var withdrawn = ReadRevoked(h).Select(e => e.Serial).ToHashSet(); var added = 0;
            foreach (var (name, sig, bytes) in fresh)
            {
                if (bytes == null)
                {
                    var tries = seen.GetValueOrDefault(name) is { } t && t.StartsWith(sig + "?", StringComparison.Ordinal) ? t[(sig.Length + 1)..].Length + 1 : 1;
                    seen[name] = tries >= 3 ? sig : sig + "?" + new string('.', tries);
                    continue;
                }
                var note = SealNotes.Read(bytes);
                using var cert = note?.Cert;
                var serial = cert == null ? "" : Crypto.NormSerial(cert.SerialNumber);
                if (cert == null || withdrawn.Contains(serial) || !Department.IssuedBy(cert, ca, now < cert.NotAfter ? now : cert.NotAfter.AddMinutes(-1))) { seen[name] = sig; ignored.Add(name); continue; }
                var have = SealsOf(h, serial);
                // This computer's clock went back: what is written down now would look older than it is. It waits until the clock is right again.
                if (have.Count > 0 && have.Max(x => x.At) > now + TimeSpan.FromMinutes(5)) continue;
                var known = have.Select(x => x.Id).ToHashSet(StringComparer.Ordinal);
                var add = note!.Value.Ids.Where(known.Add).Take(Math.Max(0, MostSeals - have.Count)).ToList();
                if (add.Count > 0)
                {
                    Files.MakeSecretDir(SealsDir(h)); var path = Path.Combine(SealsDir(h), serial + ".txt");
                    using var fs = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read);
                    var torn = false; if (fs.Length > 0) { fs.Seek(-1, SeekOrigin.End); torn = fs.ReadByte() != '\n'; }
                    fs.Seek(0, SeekOrigin.End);
                    fs.Write(Encoding.ASCII.GetBytes((torn ? "\n" : "") + string.Concat(add.Select(i => $"{Time.Iso(now)} {i}\n")))); fs.Flush(true);
                    added += add.Count;
                }
                seen[name] = sig;
            }
            return (added, ignored);
        });
    }

    /// <summary>Writes down which seals of a certificate stay good, under the fingerprint of that very list. The signed list of withdrawn certificates names the fingerprint.</summary>
    private static (string? Sha, int Count) KeepBefore(Home h, string serial, DateTimeOffset lostOn)
    {
        var ids = SealsOf(h, serial).Where(s => s.At < lostOn).Select(s => s.Id).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        if (ids.Count == 0) return (null, 0);
        var bytes = Encoding.ASCII.GetBytes(string.Concat(ids.Select(i => i + "\n"))); var sha = Crypto.Sha256Hex(bytes).ToLowerInvariant();
        Directory.CreateDirectory(KeptDir(h)); Files.WriteAtomic(Path.Combine(KeptDir(h), sha + ".txt"), bytes);
        return (sha, ids.Count);
    }

    /// <summary>Copies the lists of seals that stay good which the given list names and the folder does not have yet. A copy that is not exactly what the list names is no copy.</summary>
    internal static bool CopyKept(string list, Func<string, string> from, Func<string, string> to)
    {
        var all = true;
        foreach (var sha in RevocationList.Entries(list).Select(e => e.Kept).OfType<string>().Distinct())
        {
            if (File.Exists(to(sha))) continue;
            try
            {
                var bytes = File.Exists(from(sha)) ? Files.ReadSmall(from(sha), MaxKept, TimeSpan.FromSeconds(15)) : null;
                if (bytes == null || Crypto.Sha256Hex(bytes).ToLowerInvariant() != sha) { all = false; continue; }
                Directory.CreateDirectory(Path.GetDirectoryName(to(sha))!); Files.WriteAtomic(to(sha), bytes);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { all = false; }
        }
        return all;
    }

    /// <summary>The first moment the computer may have been in the wrong hands, in this computer's own time: 2026-12-18 or "2026-12-18 14:30".</summary>
    public static DateTimeOffset ParseLostOn(string text)
    {
        foreach (var form in new[] { "yyyy-MM-dd", "yyyy-MM-dd HH:mm" })
            if (DateTime.TryParseExact(text.Trim(), form, CultureInfo.InvariantCulture, DateTimeStyles.None, out var day)) return new DateTimeOffset(day, Time.ReadingZone.GetUtcOffset(day)).ToUniversalTime();
        throw new SealException($"I cannot read the day '{Display.Safe(text)}'. Write it like 2026-12-18, or with the time like \"2026-12-18 14:30\".");
    }

    /// <summary>One line for 'authority list': how much is on record, so nobody finds out on the day a computer is lost.</summary>
    private static string SealsLine(Home h)
    {
        var count = Directory.Exists(SealsDir(h)) ? Directory.GetFiles(SealsDir(h), "*.txt").Sum(f => File.ReadLines(f).Count(l => SealLine.IsMatch(l))) : 0;
        return count == 0 ? "No seals are on record here yet. If a department is withdrawn now, everything it sealed fails the check."
            : $"{count:N0} seal{(count == 1 ? " is" : "s are")} on record here. If a computer is lost, what it sealed before that day can stay good: authority revoke --name NAME --lost-on DAY";
    }
}
