using System.Numerics;
using System.Text.Json;
namespace SonsetSeal.Content;

/// <summary>
/// The records this computer knows, one small file each, in the program's own folder. They are copied to and from the company share, so a computer
/// that is offline can still recognise what it has already seen. Nothing here is trusted: a record found this way is verified before it is used.
/// </summary>
internal sealed class RecordStore
{
    public const int MaxRecords = 200_000, MaxCandidates = 200, CopyPerPass = 500;
    internal sealed class Entry
    {
        public string File = ""; public string Text = "", Body = ""; public uint[]? Mh; public ulong[]? Look;
    }

    public static string Local(Home home) => Path.Combine(home.Root, "records");
    public static string Shared(string share) => Path.Combine(share, "Records");
    private static readonly System.Text.RegularExpressions.Regex NameRule = new("^[0-9a-f]{64}\\.record\\z");

    private readonly string _folder;
    private readonly Dictionary<string, Entry?> _all = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<Entry>> _byText = new(), _byBody = new();
    private readonly List<Entry> _documents = [];
    private readonly List<Entry> _pictures = [];
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, RecordStore> Open = new();

    private RecordStore(string folder) => _folder = folder;
    public int Count { get { lock (_all) return _all.Values.Count(e => e != null); } }

    /// <summary>One store per folder and program run: what was read once is not read again, only new files are added.</summary>
    public static RecordStore At(string folder) { var s = Open.GetOrAdd(Path.GetFullPath(folder), f => new RecordStore(f)); s.Refresh(); return s; }

    /// <summary>Saves a record under the hash of its own bytes and returns the file's name.</summary>
    public static string Save(string folder, byte[] record)
    {
        Directory.CreateDirectory(folder);
        var name = Crypto.Sha256Hex(record).ToLowerInvariant() + ContentRecord.Suffix;
        var path = Path.Combine(folder, name);
        if (!File.Exists(path)) Files.WriteAtomic(path, record);
        return name;
    }

    /// <summary>Where this computer's own new records wait until the company share has them. A record removed from the share later is not put back.</summary>
    public static string Outbox(Home home) => Path.Combine(home.Root, "records-to-send");
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, (Task<int?> Work, long At)> Running = new();
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> Refused = new();
    public static readonly TimeSpan Often = TimeSpan.FromSeconds(15), Seldom = TimeSpan.FromMinutes(10);

    /// <summary>Keeps a record this computer just made: for its own lookups, and for the company share.</summary>
    public static void Keep(Home home, byte[] record, bool send) { Save(Local(home), record); if (send) Save(Outbox(home), record); }

    /// <summary>Puts waiting records into the company share. Null when the share did not answer; they then wait for the next time.</summary>
    public static int? Send(Home home, string share, TimeSpan notSoonerThan) => Within("send|" + home.Root, notSoonerThan, () =>
    {
        var outbox = Outbox(home); int sent = 0;
        if (!Directory.Exists(outbox) || !Directory.Exists(share)) return Directory.Exists(share) ? 0 : null;
        Directory.CreateDirectory(Shared(share));
        foreach (var name in RecordNames(outbox).Take(CopyPerPass))
            if (Copy(Path.Combine(outbox, name), Shared(share), name, null)) { File.Delete(Path.Combine(outbox, name)); sent++; }
        return sent;
    });

    /// <summary>
    /// Brings the company's records to this computer. A record is only taken in when a department the company certified signed it, so nobody who can
    /// merely write into the share can fill this computer up. It is verified again each time it is used, since a department can be withdrawn later.
    /// </summary>
    public static int? Fetch(Home home, string share, TrustPolicy trust, DateTimeOffset now, TimeSpan notSoonerThan) => Within("fetch|" + home.Root, notSoonerThan, () =>
    {
        if (!Directory.Exists(share)) return null;
        if (!Directory.Exists(Shared(share))) return 0;
        Directory.CreateDirectory(Local(home));
        var here = RecordNames(Local(home)); int taken = 0;
        foreach (var name in RecordNames(Shared(share)).Except(here).Where(n => !Refused.ContainsKey(n)).Take(Math.Min(CopyPerPass, Math.Max(0, MaxRecords - here.Count))))
        {
            if (Copy(Path.Combine(Shared(share), name), Local(home), name, Certified)) taken++;
            bool Certified(byte[] bytes)
            {
                if (ContentRecord.Verify(bytes, trust, now).Status is "RECORD_OK" or "REVOKED" or "CANNOT_CONFIRM") return true;
                Refused[name] = true;   // its bytes can never change under this name, so it is not looked at again
                return false;
            }
        }
        return taken;
    });

    /// <summary>Runs one exchange with the share on its own thread, so a share that does not answer cannot freeze a box. Null when it did not finish in time or failed.</summary>
    internal static int? Within(string key, TimeSpan notSoonerThan, Func<int?> work)
    {
        if (Running.TryGetValue(key, out var last) && (!last.Work.IsCompleted || System.Diagnostics.Stopwatch.GetElapsedTime(last.At) < notSoonerThan)) return null;
        var task = Task.Run(() => { try { return work(); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; } });
        Running[key] = (task, System.Diagnostics.Stopwatch.GetTimestamp());
        return task.Wait(TimeSpan.FromSeconds(20)) ? task.Result : null;
    }

    private static HashSet<string> RecordNames(string folder) => Directory.EnumerateFiles(folder, "*" + ContentRecord.Suffix).Select(f => Path.GetFileName(f)).Where(n => NameRule.IsMatch(n)).ToHashSet(StringComparer.Ordinal);

    /// <summary>Copies one record. A file whose name is not the hash of its bytes stays where it is, so nobody can slip another content under a known name.</summary>
    private static bool Copy(string from, string toFolder, string name, Func<byte[], bool>? wanted)
    {
        try
        {
            var bytes = ReadRecord(from);
            if (bytes == null || Crypto.Sha256Hex(bytes).ToLowerInvariant() + ContentRecord.Suffix != name || wanted?.Invoke(bytes) == false) return false;
            var to = Path.Combine(toFolder, name);
            if (!File.Exists(to)) Files.WriteAtomic(to, bytes);
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
    }

    private static byte[]? ReadRecord(string path)
    {
        if (Files.IsLink(path)) return null;
        var info = new FileInfo(path);
        return !info.Exists || info.Length > ContentRecord.MaxBytes ? null : File.ReadAllBytes(path);
    }

    public byte[]? Read(Entry e)
    {
        try { return ReadRecord(Path.Combine(_folder, e.File)); }
        catch (Exception x) when (x is IOException or UnauthorizedAccessException) { return null; }
    }

    private void Refresh()
    {
        lock (_all)
        {
            if (!Directory.Exists(_folder)) return;
            foreach (var name in RecordNames(_folder))
            {
                if (_all.Count >= MaxRecords) break;
                if (_all.ContainsKey(name)) continue;
                Entry? e = null;
                try { if (ReadRecord(Path.Combine(_folder, name)) is { } bytes) e = Index(name, bytes); }
                catch (Exception x) when (x is IOException or UnauthorizedAccessException) { continue; }
                _all[name] = e;
            }
        }
    }

    private Entry? Index(string name, byte[] bytes)
    {
        try
        {
            using var json = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 16 });
            var signed = json.RootElement.GetProperty("signed"); var e = new Entry { File = name };
            if (signed.TryGetProperty("doc", out var doc))
            {
                e.Text = doc.GetProperty("text_sha256").GetString()!; e.Body = doc.GetProperty("body_sha256").GetString()!; e.Mh = Norm.MhParse(doc.GetProperty("mh").GetString()!);
                Put(_byText, e.Text, e); Put(_byBody, e.Body, e);
                _documents.Add(e);
            }
            else { e.Look = Dsc.ParseQ(signed.GetProperty("picture").GetProperty("look").GetString()!); _pictures.Add(e); }
            return e;
        }
        catch (Exception x) when (x is JsonException or KeyNotFoundException or InvalidOperationException or FormatException or ArgumentException or NullReferenceException or OverflowException) { return null; }
        static void Put<T>(Dictionary<T, List<Entry>> d, T k, Entry e) where T : notnull { if (!d.TryGetValue(k, out var l)) d[k] = l = []; l.Add(e); }
    }

    // ------------------------------------------------------------------------ finding candidates, never a verdict

    public List<(Entry E, string How)> ForDocument(DocPrint p)
    {
        lock (_all)
        {
            if (_byText.TryGetValue(p.TextSha, out var t)) return t.Take(MaxCandidates).Select(e => (e, "exact")).ToList();
            if (_byBody.TryGetValue(p.BodySha, out var b)) return b.Take(MaxCandidates).Select(e => (e, "body")).ToList();
            // Every known document is compared: 64 numbers each, so even many thousands take a few milliseconds, and a heavily changed copy is not missed.
            return _documents.Select(e => (e, near: Norm.MhEqual(p.Mh, e.Mh!))).Where(x => x.near >= 14).OrderByDescending(x => x.near).Take(MaxCandidates).Select(x => (x.e, "near")).ToList();
        }
    }

    /// <summary>The records whose overall look is nearest, trying the picture flipped and turned as well.</summary>
    public List<(Entry E, int Distance, int Turn)> ForPicture(IReadOnlyList<ulong[]> turned, int within, int take)
    {
        lock (_all)
            return _pictures.Select(e => { var (d, t) = Enumerable.Range(0, turned.Count).Select(i => (Dsc.DistQ(turned[i], e.Look!), i)).Min(); return (e, d, t); })
                .Where(x => x.d <= within).OrderBy(x => x.d).Take(take).ToList();
    }
}
