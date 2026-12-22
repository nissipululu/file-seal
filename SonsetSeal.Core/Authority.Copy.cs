using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace SonsetSeal;

/// <summary>
/// A copy of the authority for the day its computer is lost. One file, encrypted with a recovery code that the program makes and shows once. Without a copy
/// the company would have to start over: a new authority, and every department set up again.
/// </summary>
public static partial class Authority
{
    /// <summary>Digits and capitals without I, L, O and U, so nothing on paper can be read two ways. Thirty of them hold 150 bits, which nobody can guess.</summary>
    private const string CodeLetters = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    private const int CodeLength = 30;
    private const string CopyKind = "sonset-authority-copy", CopyEnding = ".authority";
    private static readonly byte[] CopyUse = "SONSET AUTHORITY COPY 1"u8.ToArray();
    private const int MaxCopy = 256 << 20;
    private static readonly Regex CopiedName = new("^(ca\\.pem|ca\\.key\\.pem|issued\\.json|revoked\\.json|share\\.txt|issued/[A-Za-z0-9_-]{1,120}\\.pem|seals/[0-9A-F]{1,64}\\.txt|kept/[0-9a-f]{64}\\.txt)\\z");

    private static string LastCopyFile(Home h) => Path.Combine(h.Authority, "last-copy.json");

    private static byte[] CopyKey(string code, byte[] salt) => HKDF.DeriveKey(HashAlgorithmName.SHA256, Encoding.ASCII.GetBytes(code), 32, salt, CopyUse);

    /// <summary>What a person typed, without its spaces and dashes, and with the letters the code never uses read as the digits they look like.</summary>
    internal static string ReadCode(string? typed) =>
        Regex.Replace((typed ?? "").ToUpperInvariant().Replace('O', '0').Replace('I', '1').Replace('L', '1'), "[^0-9A-Z]", "");

    /// <summary>What the copy says on its outside. It is not secret, but it is sealed along with the rest, so nobody can change it.</summary>
    private static byte[] Outside(JsonObject o) => Canonical.Bytes(new JsonObject { ["v"] = (int)o["v"]!, ["kind"] = (string)o["kind"]!, ["authority"] = (string)o["authority"]!, ["fingerprint"] = (string)o["fingerprint"]!, ["made_at"] = (string)o["made_at"]! });

    public static string Backup(Home h, string to, DateTimeOffset now) => Backup(h, to, now, out _);

    /// <summary>Writes one encrypted file with everything the authority is, reads it back to prove it opens, and gives the recovery code. The code is kept nowhere.</summary>
    internal static string Backup(Home h, string to, DateTimeOffset now, out string code)
    {
        NeedCa(h);
        var folder = Path.GetFullPath(to); var shown = "";
        if (!Directory.Exists(folder)) throw new SealException($"There is no folder {Display.Safe(folder)}. Give a folder on another disk, for example a USB stick.");
        if (Files.IsUnder(Files.Resolve(folder), Files.Resolve(h.Root))) throw new SealException("That folder is inside the authority's own settings, so it would be lost with them. Give a folder on another disk, for example a USB stick.");
        if (ShareOf(h) is { } share && Files.IsUnder(Files.Resolve(folder), Files.Resolve(share))) throw new SealException("That folder is in the company share, where everybody can take it. Give a folder only the issuing department has, for example on a USB stick.");
        var path = InTurn(h, () =>
        {
            using var ca = X509Certificate2.CreateFromPem(File.ReadAllText(h.CaPem));
            var (department, company) = Names.Parts(ca.SubjectName);
            var files = new JsonObject();
            foreach (var file in new[] { h.CaKey, h.CaPem, h.IssuedList, h.RevokedList, h.ShareFile }.Where(File.Exists).Concat(Directory.Exists(h.IssuedDir) ? Directory.GetFiles(h.IssuedDir, "*.pem") : []).Concat(new[] { SealsDir(h), KeptDir(h) }.Where(Directory.Exists).SelectMany(d => Directory.GetFiles(d, "*.txt"))))
                files[Path.GetRelativePath(h.Authority, file).Replace('\\', '/')] = Convert.ToBase64String(File.ReadAllBytes(file));
            shown = new string(Enumerable.Range(0, CodeLength).Select(_ => CodeLetters[RandomNumberGenerator.GetInt32(CodeLetters.Length)]).ToArray());
            byte[] salt = RandomNumberGenerator.GetBytes(16), nonce = RandomNumberGenerator.GetBytes(12), inside = Encoding.UTF8.GetBytes(files.ToJsonString()), hidden = new byte[inside.Length], tag = new byte[16];
            var copy = new JsonObject { ["v"] = 1, ["kind"] = CopyKind, ["authority"] = Names.Label(department, company), ["fingerprint"] = Crypto.Sha256Hex(ca), ["made_at"] = Time.Iso(now) };
            using (var aes = new AesGcm(CopyKey(shown, salt), 16)) aes.Encrypt(nonce, inside, hidden, tag, Outside(copy));
            CryptographicOperations.ZeroMemory(inside);
            copy["salt"] = Convert.ToBase64String(salt); copy["nonce"] = Convert.ToBase64String(nonce); copy["tag"] = Convert.ToBase64String(tag); copy["data"] = Convert.ToBase64String(hidden);
            var target = "";
            for (var n = 1; target.Length == 0 || File.Exists(target); n++) target = Path.Combine(folder, $"File Seal authority {now.ToLocalTime():yyyy-MM-dd}{(n == 1 ? "" : $" {n}")}{CopyEnding}");
            try { Files.WriteSecret(target, copy.ToJsonString()); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { throw new SealException($"The copy could not be written. {Display.Safe(e.Message)}"); }
            if (OpenCopy(target, shown).Files.Count != files.Count) throw new SealException("The copy could not be read back, so do not rely on it. Try another disk.");
            Files.SaveJson(LastCopyFile(h), new JsonObject { ["made_at"] = Time.Iso(now), ["issued"] = ((JsonArray)Files.LoadJson(h.IssuedList, new JsonArray())).Count });
            return target;
        });
        code = string.Join(" ", shown.Chunk(5).Select(c => new string(c)));
        return $"Made a copy of the authority and read it back: {path}\n" +
               $"  Recovery code: {code}\n" +
               "  Write the code on paper now. It is shown only this once and is stored nowhere. Without it the copy cannot be opened by anyone.\n" +
               "  Keep the paper and the copy in two different places, both away from this computer. Whoever has both can sign as your company.\n" +
               "  To put the authority on another computer: sonsetseal authority restore --from COPY\n" +
               "  Make a new copy after you approve departments. 'authority list' says when it is time.";
    }

    private static (JsonObject Outside, Dictionary<string, byte[]> Files) OpenCopy(string path, string code)
    {
        JsonObject o; byte[] salt, nonce, tag, hidden;
        try
        {
            if (!File.Exists(path)) throw new SealException($"I cannot find {Display.Safe(path)}.");
            if (new FileInfo(path).Length > MaxCopy) throw new SealException("That file is not a copy of an authority.");
            o = JsonNode.Parse(File.ReadAllText(path)) as JsonObject ?? throw new FormatException();
            if ((string?)o["kind"] != CopyKind) throw new FormatException();
            if ((int)o["v"]! != 1) throw new SealException("This copy was made by a newer version of the program. Use that version.");
            (salt, nonce, tag, hidden) = (Convert.FromBase64String((string)o["salt"]!), Convert.FromBase64String((string)o["nonce"]!), Convert.FromBase64String((string)o["tag"]!), Convert.FromBase64String((string)o["data"]!));
            if (nonce.Length != 12 || tag.Length != 16) throw new FormatException();
        }
        catch (Exception e) when (e is JsonException or FormatException or InvalidOperationException or NullReferenceException or InvalidCastException or ArgumentException) { throw new SealException("That file is not a copy of an authority, or it is damaged."); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { throw new SealException($"The copy could not be read. {Display.Safe(e.Message)}"); }
        var inside = new byte[hidden.Length];
        try { using var aes = new AesGcm(CopyKey(code, salt), 16); aes.Decrypt(nonce, hidden, tag, inside, Outside(o)); }
        catch (Exception e) when (e is CryptographicException or NullReferenceException or InvalidOperationException) { throw new SealException("The recovery code does not open this copy. Check every letter, and that the code belongs to this copy: each copy has its own."); }
        return (o, JsonNode.Parse(inside)!.AsObject().ToDictionary(f => f.Key, f => Convert.FromBase64String((string)f.Value!)));
    }

    /// <summary>
    /// Puts a copied authority on this computer. What happened since the copy was made is taken in from the company share: who was withdrawn, and the certificates
    /// that were issued. A copy that knows less must never undo a withdrawal, so without the share (or the newest list) it is not put back at all.
    /// </summary>
    /// <param name="share">Where the company share is now, when that is not where it was.</param>
    /// <param name="list">For a company with no share: the newest revoked.json, taken from any checking computer.</param>
    public static string Restore(Home h, string from, string typedCode, string? share, string? list, DateTimeOffset now)
    {
        if (File.Exists(h.CaKey) || File.Exists(h.CaPem)) throw new SealException($"This computer already has an authority in {Display.Safe(h.Authority)}. I will not write over it. If it is the broken one, move that folder away yourself first.");
        var code = ReadCode(typedCode);
        if (code.Length != CodeLength) throw new SealException($"The recovery code has {CodeLength} letters and digits. I read {code.Length}.");
        var (outside, files) = OpenCopy(from, code);
        var made = Time.ParseIso((string)outside["made_at"]!);
        if (!files.ContainsKey("ca.key.pem") || !files.ContainsKey("ca.pem") || files.Keys.Any(n => !CopiedName.IsMatch(n))) throw new SealException("That copy does not hold an authority.");
        using var ca = X509Certificate2.CreateFromPem(Encoding.UTF8.GetString(files["ca.pem"]));
        using (var key = ECDsa.Create())
        {
            key.ImportFromPem(Encoding.UTF8.GetString(files["ca.key.pem"]));
            if (!key.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(ca.PublicKey.ExportSubjectPublicKeyInfo())) throw new SealException("The key in that copy does not belong to its authority.");
        }

        // Before anything is written: is the newest list of withdrawn certificates within reach?
        var where = share != null ? Path.GetFullPath(share) : files.TryGetValue("share.txt", out var noted) ? Encoding.UTF8.GetString(noted).Trim() : null;
        string? newest;
        if (list != null)
        {
            try { newest = Files.ReadSmallText(Path.GetFullPath(list)); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { throw new SealException($"The list could not be read. {Display.Safe(e.Message)}"); }
            if (!RevocationList.SignedBy(newest, ca)) throw new SealException("That list was not signed by this authority.");
        }
        else if (where == null)
            throw new SealException($"This company has no share, so I cannot know who was withdrawn after {Time.Day(made)}, when the copy was made. Take the file revoked.json from the trust folder of a checking computer and give it with --list.");
        else if ((newest = ListInShare(where, ca)) == null)
            throw new SealException($"The company share {Display.Safe(where)} cannot be reached, or it holds no list signed by this authority. Withdrawals made after {Time.Day(made)} are only there, so nothing was put back. Connect the share and try again, or say where it is now with --share.");

        Files.MakeSecretDir(h.Root); Files.MakeSecretDir(h.Authority); foreach (var d in new[] { h.IssuedDir, SealsDir(h), KeptDir(h) }) Directory.CreateDirectory(d);
        // The key goes in last. Until it is there this computer has no authority, so a restore that breaks off half way can simply be done again.
        foreach (var (name, bytes) in files.Where(f => f.Key is not ("ca.key.pem" or "share.txt" or "issued.json"))) Files.WriteAtomic(Path.Combine(h.Authority, name.Replace('/', Path.DirectorySeparatorChar)), bytes);
        var issued = files.TryGetValue("issued.json", out var kept) ? JsonNode.Parse(kept)!.AsArray() : [];
        foreach (var o in issued.Select(i => i!.AsObject())) o["file"] = Path.Combine(h.IssuedDir, Regex.Split((string)o["file"]!, "[/\\\\]")[^1]);
        var learned = where == null ? [] : LearnIssued(h, where, ca, issued, now);
        Files.SaveJson(h.IssuedList, issued);
        // Without a share the list itself is the newest one there is, so the next one is counted from it.
        if (RevocationList.NumberOf(newest) is { } ahead && (!files.TryGetValue("revoked.json", out var before) || ahead > (RevocationList.NumberOf(Encoding.UTF8.GetString(before)) ?? 0))) Files.WriteAtomic(h.RevokedList, newest);
        if (where != null) Files.WriteAtomic(h.ShareFile, where);
        Files.SaveJson(LastCopyFile(h), new JsonObject { ["made_at"] = Time.Iso(made), ["issued"] = issued.Count - learned.Count });
        Files.WriteSecret(h.CaKey, Encoding.UTF8.GetString(files["ca.key.pem"]));
        var signed = Publish(h, now, ListDays(h), null);
        return $"The authority '{Display.Safe((string?)outside["authority"])}' is on this computer now, from the copy made on {Time.Day(made)}.\n" +
               $"  Its list of withdrawn certificates goes on where it was, as number {(int)signed["number"]!} with {signed["revoked"]!.AsArray().Count} on it{(where == null ? "" : ", and the company share has it")}.\n" +
               (learned.Count == 0 ? "" : $"  Learned from the company share, issued after the copy was made: {string.Join(", ", learned.Select(n => Display.Safe(n)))}.\n") +
               (where == null ? $"  Certificates issued after {Time.Day(made)} are not known here. To withdraw one of those, ask its department to be set up again.\n  Copy {h.Trust} to every checking computer.\n" : "") +
               "  One more step on this computer: sonsetseal authority autostart --install\n" +
               "  If the old computer was stolen, whoever has it may have the authority's key: then do not go on with this authority, make a new one. If the old computer is found again, do not run both.";
    }

    /// <summary>The certificates in the share that this authority signed and does not remember. Only the newest one of each department is there.</summary>
    private static List<string> LearnIssued(Home h, string share, X509Certificate2 ca, JsonArray issued, DateTimeOffset now)
    {
        var known = issued.Select(i => (string)i!["serial"]!).ToHashSet(); var learned = new List<string>(); var folder = Path.Combine(share, "Certificates");
        if (!Files.RunWithin(share, () => Directory.Exists(folder) ? Directory.GetFiles(folder, "*.pem").Order(StringComparer.Ordinal).Take(5000).ToArray() : [], out var found)) return learned;
        foreach (var file in found!)
        {
            try
            {
                using var cert = X509Certificate2.CreateFromPem(Files.ReadSmallText(file));
                var serial = Crypto.NormSerial(cert.SerialNumber); var name = Names.CleanStrict(Names.Parts(cert.SubjectName).Common, "department name");
                if (known.Contains(serial) || !Department.IssuedBy(cert, ca, now)) continue;
                var path = Path.Combine(h.IssuedDir, $"{Names.Slug(name)}-{serial}.pem");
                Files.WriteAtomic(path, cert.ExportCertificatePem());
                issued.Add(new JsonObject
                {
                    ["serial"] = serial, ["name"] = name, ["issued_at"] = Time.Iso(cert.NotBefore), ["key_sha256"] = Crypto.KeySha256Hex(cert.PublicKey),
                    ["not_before"] = Time.Iso(cert.NotBefore), ["not_after"] = Time.Iso(cert.NotAfter), ["file"] = path
                });
                known.Add(serial); learned.Add(name);
            }
            // Anything else that lies in the folder is not a certificate of this authority and is passed over.
            catch (Exception e) when (e is CryptographicException or SealException or IOException or UnauthorizedAccessException or ArgumentException) { }
        }
        return learned;
    }

    /// <summary>One line for 'authority list': whether there is a copy, and whether it is behind.</summary>
    private static string CopyLine(Home h, int issued)
    {
        const string how = " Make one: sonsetseal authority backup --to FOLDER";
        try
        {
            if (File.Exists(LastCopyFile(h)) && JsonNode.Parse(File.ReadAllText(LastCopyFile(h))) is JsonObject o)
            {
                var since = issued - (int)o["issued"]!;
                return $"The last copy of this authority was made on {Time.Day(Time.ParseIso((string)o["made_at"]!))}." + (since <= 0 ? "" : $" {since} certificate{(since == 1 ? " was" : "s were")} issued since, so it is time for a new one: sonsetseal authority backup --to FOLDER");
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException or FormatException or InvalidOperationException or NullReferenceException or InvalidCastException) { }
        return "There is NO COPY of this authority. If this computer is lost, every department has to be set up again." + how;
    }
}
