using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace SonsetSeal;

public sealed class Home(string path)
{
    public string Root { get; } = Path.GetFullPath(path);
    public string Authority => Path.Combine(Root, "authority");
    public string CaKey => Path.Combine(Authority, "ca.key.pem");
    public string CaPem => Path.Combine(Authority, "ca.pem");
    public string IssuedList => Path.Combine(Authority, "issued.json");
    public string IssuedDir => Path.Combine(Authority, "issued");
    public string RevokedList => Path.Combine(Authority, "revoked.json");
    public string Trust => Path.Combine(Root, "trust");
    public string Departments => Path.Combine(Root, "departments");
    /// <summary>Where the authority remembers its company share folder (requests in, certificates and the trust folder out).</summary>
    public string ShareFile => Path.Combine(Authority, "share.txt");
    /// <summary>On a checking computer: the highest withdrawn list number seen for each authority, so an older list cannot be slipped back in.</summary>
    public string SeenLists => Path.Combine(Root, "seen-lists.json");

    public static string DefaultPath() =>
        Environment.GetEnvironmentVariable("SONSETSEAL_HOME")
        ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".sonsetseal");
}

/// <param name="LostOn">Set when IT named the day the computer was lost: what the authority had on record before then stays good.</param>
/// <param name="Kept">The fingerprint of the list of those seals (see Authority.Seals). A program that does not know this field refuses everything the signer sealed, which is the safe side.</param>
public sealed record RevokedEntry(string Serial, string Name, DateTimeOffset RevokedAt, string Reason, DateTimeOffset? LostOn = null, string? Kept = null)
{
    public JsonObject ToJson()
    {
        var o = new JsonObject { ["serial"] = Serial, ["name"] = Name, ["revoked_at"] = Time.Iso(RevokedAt), ["reason"] = Reason };
        if (LostOn is { } day) o["lost_on"] = Time.Iso(day);
        if (Kept != null) o["kept_sha256"] = Kept;
        return o;
    }

    public static RevokedEntry FromJson(JsonNode? item)
    {
        var o = item!.AsObject();
        // It becomes a file name, so it is a fingerprint or the whole list is refused.
        if (o["kept_sha256"] is { } k && !SealNotes.IdRule.IsMatch((string)k!)) throw new FormatException();
        return new(Crypto.NormSerial((string)o["serial"]!), (string)o["name"]!, Time.ParseIso((string)o["revoked_at"]!), (string)o["reason"]!,
            o["lost_on"] is { } day ? Time.ParseIso((string)day!) : null, (string?)o["kept_sha256"]);
    }
}

/// <summary>The signed list of withdrawn certificates. A checker that cannot confirm the list refuses.</summary>
public static class RevocationList
{
    public static JsonObject Create(ECDsa caKey, string caSerial, DateTimeOffset now, int days, IEnumerable<RevokedEntry> entries, int number)
    {
        var array = new JsonArray();
        foreach (var e in entries) array.Add(e.ToJson());
        var body = new JsonObject
        {
            ["v"] = 1, ["number"] = number, ["ca_serial"] = caSerial, ["issued_at"] = Time.Iso(now),
            ["next_update"] = Time.Iso(now.AddDays(days)), ["revoked"] = array
        };
        var signature = Crypto.SignEc(caKey, Canonical.Bytes(body));
        body["signature"] = Convert.ToBase64String(signature);
        return body;
    }

    /// <summary>True when the text is a list signed by this authority, whatever its dates. A list from a shared folder must pass this before it may replace the one a checking computer already has.</summary>
    internal static bool SignedBy(string json, X509Certificate2 ca)
    {
        try
        {
            var doc = (JsonObject)JsonNode.Parse(json)!;
            var signature = Convert.FromBase64String((string)doc["signature"]!);
            doc.Remove("signature");
            return Crypto.Verify(ca, Canonical.Bytes(doc), signature);
        }
        catch (Exception e) when (e is JsonException or InvalidCastException or NullReferenceException or FormatException or ArgumentException or InvalidOperationException) { return false; }
    }

    /// <summary>The day a list was signed and the day it runs out. Only for a list whose signature was checked.</summary>
    internal static (DateTimeOffset From, DateTimeOffset Until) Dates(string json)
    {
        var o = (JsonObject)JsonNode.Parse(json)!;
        return (Time.ParseIso((string)o["issued_at"]!), Time.ParseIso((string)o["next_update"]!));
    }

    /// <summary>Who is on a list. Only for a list whose signature was checked.</summary>
    internal static List<RevokedEntry> Entries(string json) => JsonNode.Parse(json)!["revoked"]!.AsArray().Select(RevokedEntry.FromJson).ToList();

    /// <summary>The number written into a list, or null when it cannot be read.</summary>
    internal static int? NumberOf(string json)
    {
        try { return (JsonNode.Parse(json) as JsonObject)?["number"] is JsonValue v && v.TryGetValue<int>(out var n) ? n : null; }
        catch (JsonException) { return null; }
    }

    /// <summary>Returns null when the list is good, otherwise the plain reason it cannot be used.</summary>
    public static string? Verify(string json, X509Certificate2 ca, DateTimeOffset now, out List<RevokedEntry> entries, out int number)
    {
        entries = [];
        number = 0;
        try
        {
            var doc = (JsonObject)JsonNode.Parse(json)!;
            var signature = Convert.FromBase64String((string)doc["signature"]!);
            doc.Remove("signature");
            if (!Crypto.Verify(ca, Canonical.Bytes(doc), signature)) return "The list of withdrawn certificates was not signed by your authority.";
            var issuedAt = Time.ParseIso((string)doc["issued_at"]!);
            var nextUpdate = Time.ParseIso((string)doc["next_update"]!);
            var listNumber = doc["number"] is { } n ? (int)n : 0;
            var parsed = doc["revoked"]!.AsArray().Select(RevokedEntry.FromJson).ToList();
            if (issuedAt > now + TimeSpan.FromMinutes(5)) return "The list of withdrawn certificates is dated in the future.";
            if (now > nextUpdate) return $"The list of withdrawn certificates ran out on {Time.Day(nextUpdate)}. Get the latest trust folder.";
            entries = parsed;
            number = listNumber;
            return null;
        }
        catch (Exception e) when (e is JsonException or InvalidCastException or NullReferenceException or FormatException or ArgumentException or InvalidOperationException)
        {
            return "The list of withdrawn certificates cannot be read.";
        }
    }
}

/// <summary>
/// The company's own certificate authority, run by its issuing department. Sonset builds this system and
/// holds nothing: no keys, no certificates, no files. A department sends only a request, never its key.
/// </summary>
public static partial class Authority
{
    private const string EmailProtection = "1.3.6.1.5.5.7.3.4";
    private const string DocumentSigning = "1.3.6.1.5.5.7.3.36";
    public const int MaxDays = 1095;
    public const int UsualListDays = 30;

    /// <summary>A certificate can be renewed in its last thirty days (the last third of a shorter one). Before that a second one for the same name is refused.</summary>
    public static DateTimeOffset RenewableFrom(DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        var third = (notAfter - notBefore) / 3;
        return notAfter - (third < TimeSpan.FromDays(30) ? third : TimeSpan.FromDays(30));
    }

    private static T InTurn<T>(Home h, Func<T> work) =>
        Files.Locked(Path.Combine(h.Authority, "authority.lock"), "Another copy of this program is working with the authority right now. Try again in a moment.", work);

    /// <summary>Stops with a plain message when this computer has no authority.</summary>
    public static void Need(Home h) => NeedCa(h);

    /// <summary>True when the company share has exactly the list this computer has, or when there is no share to have it.</summary>
    public static bool ShareHasNewest(Home h) => ShareOf(h) is not { } share || ShareIsCurrent(h, share);

    private static void NeedCa(Home h)
    {
        if (!File.Exists(h.CaKey) || !File.Exists(h.CaPem))
            throw new SealException($"There is no authority in {h.Root} yet. Run 'authority init' first.");
    }

    internal static (X509Certificate2 Cert, ECDsa Key) LoadCa(Home h)
    {
        NeedCa(h);
        var key = ECDsa.Create();
        key.ImportFromPem(File.ReadAllText(h.CaKey));
        using var pub = X509Certificate2.CreateFromPem(File.ReadAllText(h.CaPem));
        return (pub.CopyWithPrivateKey(key), key);
    }

    public static string Init(Home h, string company, string department, int years, int listDays, DateTimeOffset now)
    {
        company = Names.CleanStrict(company, "company name");
        department = Names.CleanStrict(department, "issuing department name");
        if (File.Exists(h.CaKey))
            throw new SealException($"An authority already exists in {h.Root}. I will not overwrite it. Pick another --home folder, or move the old one away yourself.");
        Files.MakeSecretDir(h.Authority);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(Names.Build(department, company), key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        using var cert = request.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(years));
        Files.WriteSecret(h.CaKey, key.ExportPkcs8PrivateKeyPem());
        File.WriteAllText(h.CaPem, cert.ExportCertificatePem());
        Files.SaveJson(h.IssuedList, new JsonArray());
        Publish(h, now, listDays, null);
        return $"Created the authority '{department}, {company}'.\n" +
               $"  Secret key, never share it, never email it: {h.CaKey}\n" +
               $"  Public certificate:                         {h.CaPem}\n" +
               $"  Fingerprint to pin on checking computers:   {Crypto.Sha256Hex(cert)}\n" +
               $"  Trust folder for the checking computers:    {h.Trust}\n" +
               "  Once your departments are approved, make a copy for the day this computer breaks: sonsetseal authority backup --to FOLDER (on a USB stick, say)";
    }

    public static List<RevokedEntry> ReadRevoked(Home h)
    {
        if (!File.Exists(h.RevokedList)) return [];
        try
        {
            var doc = (JsonObject)JsonNode.Parse(File.ReadAllText(h.RevokedList))!;
            return doc["revoked"]!.AsArray().Select(RevokedEntry.FromJson).ToList();
        }
        catch (Exception e) when (e is JsonException or InvalidCastException or NullReferenceException or FormatException or ArgumentException)
        { throw new SealException($"The list of withdrawn certificates in {Display.Safe(h.RevokedList)} cannot be read. Restore it from a backup before publishing again."); }
    }

    /// <summary>How many days this authority's lists last: what the newest one was made with, so a list that renews itself keeps the length IT chose.</summary>
    public static int ListDays(Home h)
    {
        if (!File.Exists(h.RevokedList)) return UsualListDays;
        try
        {
            var (from, until) = RevocationList.Dates(File.ReadAllText(h.RevokedList));
            return Math.Clamp((int)Math.Round((until - from).TotalDays), 1, 36500);
        }
        catch (Exception e) when (e is JsonException or InvalidCastException or NullReferenceException or FormatException or ArgumentException or InvalidOperationException) { return UsualListDays; }
    }

    /// <summary>The list in the company share, if this authority signed it. Anybody else's is as good as none.</summary>
    private static string? ListInShare(string share, X509Certificate2 ca)
    {
        try
        {
            var path = Path.Combine(share, "Trust", "revoked.json");
            return Files.RunWithin(share, () => File.Exists(path) ? Files.ReadSmallText(path) : null, out var text) && text != null && RevocationList.SignedBy(text, ca) ? text : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>
    /// Every withdrawal this authority knows of, here and in the company share. When both know one, the newer list says from which day it holds, so a computer
    /// that was left behind never signs an older, wider day again. Two lists with the same number come from two computers: then the stricter day counts.
    /// </summary>
    private static List<RevokedEntry> KnownRevoked(Home h)
    {
        var ours = ReadRevoked(h);
        using var ca = X509Certificate2.CreateFromPem(File.ReadAllText(h.CaPem));
        if (ShareOf(h) is not { } share || ListInShare(share, ca) is not { } published || RevocationList.NumberOf(published) is not { } ahead) return ours;
        var number = File.Exists(h.RevokedList) ? RevocationList.NumberOf(File.ReadAllText(h.RevokedList)) ?? 0 : 0;
        if (ahead < number) return ours;
        var theirs = RevocationList.Entries(published);
        return [.. ours.Select(o => theirs.Find(t => t.Serial == o.Serial) is not { } t ? o : ahead > number ? t : Stricter(o, t)), .. theirs.Where(t => ours.All(o => o.Serial != t.Serial))];
    }

    private static RevokedEntry Stricter(RevokedEntry a, RevokedEntry b) => a.LostOn == null ? a : b.LostOn == null || b.LostOn < a.LostOn ? b : a;

    public static JsonObject Publish(Home h, DateTimeOffset now, int listDays, List<RevokedEntry>? entries)
    {
        NeedCa(h);
        return InTurn(h, () =>
        {
            var (ca, key) = LoadCa(h);
            using var _ = ca;
            using var __ = key;
            var all = entries ?? KnownRevoked(h);
            var number = File.Exists(h.RevokedList) ? RevocationList.NumberOf(File.ReadAllText(h.RevokedList)) ?? 0 : 0;
            // An authority put back from an old backup knows less than the list it published before. Every checking computer refuses a lower number, and a
            // withdrawal must never be forgotten, so what its own newer list in the share says is taken in first. The same number counts too: two copies of one
            // authority that were both cut off from the share can each have signed one.
            if (ShareOf(h) is { } share && ListInShare(share, ca) is { } published && RevocationList.NumberOf(published) is { } ahead && ahead >= number)
            {
                number = ahead;
                var known = all.Select(e => e.Serial).ToHashSet();
                all = [.. all, .. RevocationList.Entries(published).Where(e => !known.Contains(e.Serial))];
            }
            var list = RevocationList.Create(key, Crypto.NormSerial(ca.SerialNumber), now, listDays, all, number + 1);
            Files.SaveJson(h.RevokedList, list);
            SaveTrustHere(h);
            CopyTrustToShare(h);
            return list;
        });
    }

    private static void SaveTrustHere(Home h)
    {
        Directory.CreateDirectory(h.Trust);
        Files.WriteAtomic(Path.Combine(h.Trust, "ca.pem"), File.ReadAllBytes(h.CaPem));
        var list = File.ReadAllText(h.RevokedList);
        // An authority put back from a copy can be missing a list of kept seals that the share still has.
        if (ShareOf(h) is { } share) CopyKept(list, sha => KeptIn(Path.Combine(share, "Trust"), sha), sha => Path.Combine(KeptDir(h), sha + ".txt"));
        CopyKept(list, sha => Path.Combine(KeptDir(h), sha + ".txt"), sha => KeptIn(h.Trust, sha));
        Files.WriteAtomic(Path.Combine(h.Trust, "revoked.json"), File.ReadAllBytes(h.RevokedList));
    }

    /// <summary>
    /// What the list looks like after a look at it: how long it is good, whether the company share has exactly this one (null when there is no share), and
    /// whether it is dated later than this computer's clock, which means one of the two is wrong.
    /// </summary>
    public sealed record ListState(int Number, DateTimeOffset Until, bool Renewed, bool? InShare, string? Problem, bool FromTheFuture);

    /// <summary>
    /// Keeps the company's list from running out. A list is signed again when it is a day old (sooner for a list that lasts only days), and a share that
    /// does not hold the newest one, because it could not be reached earlier, gets it. The list says exactly what it said before: nobody is added or removed.
    /// </summary>
    /// <remarks>A list dated later than now is never replaced here. Either this computer's clock is behind, and a list signed with that date would be out of date
    /// on arrival and stop every check in the company, or the last one was signed while the clock was ahead. Only a person can tell which, with 'authority publish'.</remarks>
    public static ListState KeepListFresh(Home h, DateTimeOffset now)
    {
        NeedCa(h);
        return InTurn(h, () =>
        {
            using var ca = X509Certificate2.CreateFromPem(File.ReadAllText(h.CaPem));
            var share = ShareOf(h);
            var text = File.Exists(h.RevokedList) ? File.ReadAllText(h.RevokedList) : null;
            if (text != null && !RevocationList.SignedBy(text, ca))
                throw new SealException("The list of withdrawn certificates on this computer was not signed by this authority, so it was not renewed. Restore the authority folder from a backup.");
            bool due = true, future = false;
            if (text != null)
            {
                // The share can hold a newer list than this computer when the authority was put back from a backup or runs on two computers. A list that leaves
                // nobody out is taken over as it is: signing again instead would make two computers outdo each other for ever.
                var missing = false;
                if (share != null && ListInShare(share, ca) is { } published && published != text && RevocationList.NumberOf(published) >= (RevocationList.NumberOf(text) ?? 0))
                {
                    var theirs = RevocationList.Entries(published); var newer = RevocationList.NumberOf(published) > (RevocationList.NumberOf(text) ?? 0);
                    missing = !ReadRevoked(h).All(e => theirs.Find(t => t.Serial == e.Serial) is { } t && (newer || t.LostOn == e.LostOn));
                    if (!missing) { Files.WriteAtomic(h.RevokedList, text = published); SaveTrustHere(h); }
                }
                var (from, until) = RevocationList.Dates(text);
                var every = (until - from) / 4 < TimeSpan.FromDays(1) ? (until - from) / 4 : TimeSpan.FromDays(1);
                future = from > now + TimeSpan.FromMinutes(5);
                due = !future && (missing || now - from >= every);
            }
            string? problem = null;
            try
            {
                if (due) Publish(h, now, ListDays(h), null);
                else if (share != null && !ShareIsCurrent(h, share)) CopyTrustToShare(h);
            }
            catch (SealException e) when (share != null) { problem = e.Message; }
            var newest = File.ReadAllText(h.RevokedList);
            return new ListState(RevocationList.NumberOf(newest) ?? 0, RevocationList.Dates(newest).Until, due, share == null ? null : problem == null, problem, future);
        });
    }

    private static bool ShareIsCurrent(Home h, string share)
    {
        try
        {
            var list = File.ReadAllText(h.RevokedList);
            return Files.RunWithin(share, () => RevocationList.Entries(list).All(e => e.Kept == null || File.Exists(KeptIn(Path.Combine(share, "Trust"), e.Kept)) || !File.Exists(KeptIn(h.Trust, e.Kept))) && new[] { ("ca.pem", h.CaPem), ("revoked.json", h.RevokedList) }.All(f =>
                File.Exists(Path.Combine(share, "Trust", f.Item1)) && Files.ReadSmall(Path.Combine(share, "Trust", f.Item1)).AsSpan().SequenceEqual(File.ReadAllBytes(f.Item2))), out var same) && same;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
    }

    /// <summary>The company share this authority publishes to. Stops with a plain message if there is no authority or no share yet.</summary>
    private static string RequireShare(Home h)
    {
        NeedCa(h);
        return ShareOf(h) ?? throw new SealException("No company share is set up. Run 'authority share-setup' first.");
    }

    private static string? ShareOf(Home h) => File.Exists(h.ShareFile) ? File.ReadAllText(h.ShareFile).Trim() : null;

    /// <summary>Every time the list is published, the company share gets the new trust folder too, so checking computers pick it up by themselves.</summary>
    private static void CopyTrustToShare(Home h)
    {
        if (ShareOf(h) is not { } share) return;
        byte[] authority = File.ReadAllBytes(h.CaPem), list = File.ReadAllBytes(h.RevokedList);
        try
        {
            // A network folder that does not answer is given up on, so it cannot hold up a withdrawal that is being made on this computer.
            if (!Files.RunWithin(share, () =>
                {
                    // Never made here: when the share is not connected, its path can be an empty place on this computer, and a folder made there would look like the share.
                    if (!Directory.Exists(Path.Combine(share, "Trust"))) throw new IOException("its folder Trust is not there. Connect the share, or run 'authority share-setup' again if the folder was deleted");
                    Files.WriteAtomic(Path.Combine(share, "Trust", "ca.pem"), authority);
                    // What stays good goes in before the list that names it, so no computer finds a list that names something not there yet.
                    CopyKept(Encoding.UTF8.GetString(list), sha => KeptIn(h.Trust, sha), sha => KeptIn(Path.Combine(share, "Trust"), sha));
                    Files.WriteAtomic(Path.Combine(share, "Trust", "revoked.json"), list);
                    return true;
                }, out _, TimeSpan.FromSeconds(20))) throw new IOException("it did not answer in time");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // A withdrawal that did not reach the share has not reached the checking computers, so this is an error, not a warning.
            throw new SealException($"The trust folder here is up to date, but the company share could not be updated ({Display.Safe(e.Message)}). " +
                "Checking computers will not hear of this change until the share can be reached and 'authority publish' or the authority helper has run.");
        }
    }

    /// <summary>Sets up the company share: departments leave their requests in it, the issuing department leaves certificates and the trust folder.</summary>
    public static string ShareSetup(Home h, string share)
    {
        NeedCa(h);
        var root = Path.GetFullPath(share);
        // Everyone who can open the share could read the secret key if it were in or under it.
        if (Files.IsUnder(Files.Resolve(h.Authority), Files.Resolve(root)) || Files.IsUnder(Files.Resolve(root), Files.Resolve(h.Authority)))
            throw new SealException($"The company share cannot hold the authority's secret key, and {Display.Safe(h.Authority)} is in or around it. Pick a share folder somewhere else.");
        foreach (var sub in new[] { "Requests", Path.Combine("Requests", "Seals"), "Certificates", "Trust" }) Directory.CreateDirectory(Path.Combine(root, sub));
        File.WriteAllText(h.ShareFile, root);
        CopyTrustToShare(h);
        using var ca = X509Certificate2.CreateFromPem(File.ReadAllText(h.CaPem));
        File.WriteAllText(Path.Combine(root, "README.txt"),
            "Company share for the file seal.\n\n" +
            "Requests      departments leave their certificate requests here (nothing secret in them). In Seals they note the fingerprints of what they sealed.\n" +
            "Certificates  the issuing department leaves each approved department's certificate here (public).\n" +
            "Trust         the company's authority certificate and its list of withdrawn certificates. Updated on every publish.\n\n" +
            $"Authority fingerprint (SHA 256): {Crypto.Sha256Hex(ca)}\n" +
            "Everyone who can write to this folder can put files in it, so departments are given this fingerprint by the issuing department (setup --pin-root) and trust nothing else.\n");
        var fingerprint = Crypto.Sha256Hex(ca);
        return $"Set up the company share in {root}.\n" +
               $"  Authority fingerprint, the pin: {fingerprint}\n" +
               "  Give each department its own setup command, from you and not from the share. Only the name changes:\n" +
               $"    sonsetseal setup --share \"{root}\" --department \"NAME\" --pin-root {fingerprint}\n" +
               "  The pin means a department trusts only your authority, even if someone else can write into the share.\n" +
               "  Who may write where: departments need to write only into Requests. Make Trust and Certificates writable by the issuing department alone, or a withdrawal can be held back.\n" +
               "  Each department's setup prints a key fingerprint. Approve with: authority approve --name NAME --key KEY\n" +
               $"  One more step on this computer: sonsetseal authority autostart --install{(h.Root == new Home(Home.DefaultPath()).Root ? "" : $" --home \"{h.Root}\"")}\n" +
               $"  It signs a fresh list every day by itself. Without it, every check in the company stops {ListDays(h)} days after the last time somebody publishes one.";
    }

    /// <summary>The requests waiting in the share, for the issuing department to look at.</summary>
    public static IEnumerable<string> Inbox(Home h, DateTimeOffset? on = null)
    {
        var share = RequireShare(h);
        var files = Directory.Exists(Path.Combine(share, "Requests")) ? Directory.GetFiles(Path.Combine(share, "Requests"), "*.csr.pem").OrderBy(f => f, StringComparer.Ordinal).ToList() : [];
        if (files.Count == 0) yield return "No requests are waiting.";
        var now = on ?? Time.Now();
        var working = Working(h, now).ToLookup(c => c.Name, StringComparer.OrdinalIgnoreCase);
        foreach (var file in files)
        {
            string line;
            try
            {
                var request = CertificateRequest.LoadSigningRequest(DecodeRequest(Files.ReadSmall(file)), HashAlgorithmName.SHA256);
                var (cn, _) = Names.Parts(request.SubjectName);
                var before = cn == null ? null : working[NameLetters.Join(cn)].MaxBy(c => c.Until);
                line = $"{(before == null ? "WAITING" : "RENEWAL")}  {Display.Safe(cn),-32} key {Crypto.GroupedFingerprint(Crypto.KeySha256Hex(request.PublicKey))}   ({Display.Safe(Path.GetFileName(file))})" +
                       (before == null ? "" : $"   its certificate is good until {Time.Day(before.Until)}" + (now < RenewableFrom(before.From, before.Until) ? $", and can be renewed from {Time.Day(RenewableFrom(before.From, before.Until))}" : ""));
            }
            catch (Exception e) when (e is CryptographicException or System.Formats.Asn1.AsnContentException or ArgumentException or SealException or IOException or UnauthorizedAccessException)
            { line = $"UNREADABLE  {Display.Safe(Path.GetFileName(file))}"; }
            yield return line;
        }
    }

    /// <summary>
    /// One command for the issuing department: sign the waiting request of the department named and put the certificate in the share.
    /// The person types the department's name and the key fingerprint the department's own setup printed and told them. Anyone who can write
    /// to the share could swap the request for one holding their own key, so the key, not just the name, has to match what the department said.
    /// </summary>
    public static string Approve(Home h, string name, string key, int days, DateTimeOffset now) { NeedCa(h); return InTurn(h, () => ApproveNow(h, name, key, days, now)); }

    private static string ApproveNow(Home h, string name, string key, int days, DateTimeOffset now)
    {
        var share = RequireShare(h);
        var typed = Names.CleanStrict(name, "department name");
        var requestFile = RequestFile(share, typed);
        byte[] requestBytes;
        try { requestBytes = Files.ReadSmall(requestFile); }
        catch (FileNotFoundException) { throw new SealException($"No request from '{Display.Safe(typed)}' is waiting. 'authority inbox' shows what is."); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { throw new SealException($"The request from '{Display.Safe(typed)}' cannot be read safely: {Display.Safe(e.Message)}"); }
        CertificateRequest waiting;
        try { waiting = CertificateRequest.LoadSigningRequest(DecodeRequest(requestBytes), HashAlgorithmName.SHA256); }
        catch (Exception e) when (e is CryptographicException or System.Formats.Asn1.AsnContentException or ArgumentException)
        { throw new SealException("I cannot read that request, or its signature does not check out."); }

        // Approving again after the share let the first try down finds the certificate that was already issued and puts it in the share, instead of refusing.
        string issued;
        if (FindIssued(h, Crypto.KeySha256Hex(waiting.PublicKey), typed, now) is { } already) { RequireKey(waiting.PublicKey, key); issued = already; }
        else issued = SignRequest(h, requestBytes, typed, days, now, key);
        try
        {
            Directory.CreateDirectory(Path.Combine(share, "Certificates"));
            Files.WriteAtomic(Path.Combine(share, "Certificates", Names.Slug(typed) + ".pem"), File.ReadAllBytes(issued));
            // A department whose program is older asked under its older file name and looks for the answer there.
            if (Path.GetFileName(requestFile) != Names.Slug(typed) + ".csr.pem") Files.WriteAtomic(Path.Combine(share, "Certificates", Names.OlderSlug(typed) + ".pem"), File.ReadAllBytes(issued));
            Directory.CreateDirectory(Path.Combine(share, "Requests", "handled"));
            File.Move(requestFile, Path.Combine(share, "Requests", "handled", Names.Slug(typed) + "-" + Time.Iso(now).Replace(":", "") + ".csr.pem"), true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new SealException($"The certificate was issued ({Display.Safe(issued)}) but could not be put in the company share ({Display.Safe(e.Message)}). " +
                "Run the same approve command again when the share can be reached, and it will be put there.");
        }
        return $"Approved '{typed}'. Its certificate is in the share. The department's computer installs it by itself within a minute." +
               (Working(h, now).Count(c => string.Equals(c.Name, typed, StringComparison.OrdinalIgnoreCase)) > 1 ? " This was a renewal: files it sealed before stay good." : "");
    }

    /// <summary>Where a department's request waits. A program from before 0.5 can have left it under an older name, which counts only when the request in it carries this very name.</summary>
    private static string RequestFile(string share, string name)
    {
        string At(string slug) => Path.Combine(share, "Requests", slug + ".csr.pem");
        if (File.Exists(At(Names.Slug(name))) || Names.OlderSlug(name) is not { } older || !File.Exists(At(older))) return At(Names.Slug(name));
        try { return Names.Parts(CertificateRequest.LoadSigningRequest(DecodeRequest(Files.ReadSmall(At(older))), HashAlgorithmName.SHA256).SubjectName).Common is { } inside && NameLetters.Join(inside) == name ? At(older) : At(Names.Slug(name)); }
        catch (Exception e) when (e is CryptographicException or System.Formats.Asn1.AsnContentException or ArgumentException or SealException or IOException or UnauthorizedAccessException) { return At(Names.Slug(name)); }
    }

    internal sealed record Issued(string Name, string Serial, DateTimeOffset From, DateTimeOffset Until);

    /// <summary>The certificates that work today: not withdrawn and not run out.</summary>
    internal static List<Issued> Working(Home h, DateTimeOffset now)
    {
        var revoked = ReadRevoked(h).Select(r => r.Serial).ToHashSet();
        return ((JsonArray)Files.LoadJson(h.IssuedList, new JsonArray())).Select(i => i!.AsObject())
            .Select(o => new Issued(NameLetters.Join((string)o["name"]!), (string)o["serial"]!, Time.ParseIso((string)(o["not_before"] ?? o["issued_at"])!), Time.ParseIso((string)o["not_after"]!)))
            .Where(c => !revoked.Contains(c.Serial) && c.Until > now).ToList();
    }

    /// <summary>The departments whose certificate can be renewed now and has not been, and whether their request is already in the share.</summary>
    internal static List<(Issued Certificate, bool Asked)> Renewable(Home h, DateTimeOffset now)
    {
        var due = Working(h, now).GroupBy(c => c.Name, StringComparer.OrdinalIgnoreCase).Select(g => g.MaxBy(c => c.Until)!).Where(c => now >= RenewableFrom(c.From, c.Until)).ToList();
        if (due.Count == 0 || ShareOf(h) is not { } share) return due.Select(c => (c, false)).ToList();
        return Files.RunWithin(share, () => due.Select(c => (c, File.Exists(RequestFile(share, c.Name)))).ToList(), out var asked) ? asked! : due.Select(c => (c, false)).ToList();
    }

    /// <summary>A working certificate this authority already issued for this key and name, if its file is still there.</summary>
    private static string? FindIssued(Home h, string keyHash, string name, DateTimeOffset now)
    {
        var revoked = ReadRevoked(h).Select(r => r.Serial).ToHashSet();
        foreach (var item in (JsonArray)Files.LoadJson(h.IssuedList, new JsonArray()))
        {
            var o = item!.AsObject();
            if (o["key_sha256"] is { } known && (string)known! == keyHash && Names.Same((string)o["name"]!, name)
                && !revoked.Contains((string)o["serial"]!) && Time.ParseIso((string)o["not_after"]!) > now && File.Exists((string)o["file"]!))
                return (string)o["file"]!;
        }
        return null;
    }

    /// <summary>The key in a request must be the one the department told the person signing. Anyone who can write where the request waits could swap it.</summary>
    private static void RequireKey(PublicKey key, string? told)
    {
        var actual = Crypto.KeySha256Hex(key);
        var typed = System.Text.RegularExpressions.Regex.Replace(told ?? "", "[^0-9A-Fa-f]", "").ToUpperInvariant();
        if (typed.Length < 16 || !actual.StartsWith(typed, StringComparison.OrdinalIgnoreCase))
            throw new SealException($"The key does not match. The request holds key {Crypto.GroupedFingerprint(actual)}. " +
                "If that is not the key the department told you, do not approve or sign it: someone may have replaced the request.");
    }

    private static void CheckRequestedKey(PublicKey key)
    {
        switch (key.Oid.Value)
        {
            case "1.2.840.10045.2.1":
                using (var ec = ECDsa.Create())
                {
                    ec.ImportSubjectPublicKeyInfo(key.ExportSubjectPublicKeyInfo(), out _);
                    var curve = ec.ExportParameters(false).Curve.Oid.Value;
                    if (curve is not ("1.2.840.10045.3.1.7" or "1.3.132.0.34")) throw new SealException("The request uses a key curve I do not accept. Use P-256 or P-384.");
                }
                break;
            case "1.2.840.113549.1.1.1":
                using (var rsa = RSA.Create())
                {
                    rsa.ImportSubjectPublicKeyInfo(key.ExportSubjectPublicKeyInfo(), out _);
                    if (rsa.KeySize < 2048) throw new SealException("The request uses an RSA key shorter than 2048 bits.");
                    var exponent = new BigInteger(rsa.ExportParameters(false).Exponent!, isUnsigned: true, isBigEndian: true);
                    if (exponent < 65537 || exponent.IsEven) throw new SealException("The request uses an RSA key with a weak exponent.");
                }
                break;
            default:
                throw new SealException("The request uses a kind of key I do not accept.");
        }
    }

    private static byte[] DecodeRequest(byte[] bytes)
    {
        var text = Encoding.ASCII.GetString(bytes);
        if (!text.Contains("-----BEGIN")) return bytes;
        try
        {
            var fields = PemEncoding.Find(text);
            return Convert.FromBase64String(text[fields.Base64Data]);
        }
        catch (Exception e) when (e is ArgumentException or FormatException) { throw new SealException("I cannot read that request file."); }
    }

    /// <summary>
    /// The issuing department signs a department's request. The person signing types the department's name again,
    /// so a look alike name (a Cyrillic letter, an invisible character) cannot slip through. Returns the new certificate's path.
    /// </summary>
    /// <param name="expectedKey">The fingerprint of the key the department says it sent. The command line always requires it; the tests that build departments directly may leave it out.</param>
    public static string SignRequest(Home h, byte[] requestFile, string expectedName, int days, DateTimeOffset now, string? expectedKey = null)
    { NeedCa(h); return InTurn(h, () => SignRequestNow(h, requestFile, expectedName, days, now, expectedKey)); }

    private static string SignRequestNow(Home h, byte[] requestFile, string expectedName, int days, DateTimeOffset now, string? expectedKey)
    {
        var (ca, caKey) = LoadCa(h);
        using var _ = ca;
        using var __ = caKey;
        if (days > MaxDays) throw new SealException($"A department certificate can last {MaxDays} days at most.");
        CertificateRequest request;
        try { request = CertificateRequest.LoadSigningRequest(DecodeRequest(requestFile), HashAlgorithmName.SHA256); }
        catch (Exception e) when (e is CryptographicException or System.Formats.Asn1.AsnContentException or ArgumentException)
        { throw new SealException("I cannot read that request, or its signature does not check out."); }
        var (cn, _) = Names.Parts(request.SubjectName);
        var name = Names.CleanStrict(cn, "department name in the request");
        var typed = Names.CleanStrict(expectedName, "department name you typed");
        if (!string.Equals(name, typed, StringComparison.Ordinal))
            throw new SealException($"The request is for '{Display.Safe(name)}' but you said '{Display.Safe(typed)}'. Check that the request really came from that department before signing.");
        if (Names.Same(name, Names.Parts(ca.SubjectName).Common))
            throw new SealException("That is the issuing department's own name. A department cannot take it.");
        if (expectedKey != null) RequireKey(request.PublicKey, expectedKey);
        CheckRequestedKey(request.PublicKey);
        if (now.AddDays(days) > ca.NotAfter) throw new SealException("That would outlive the authority's own certificate. Ask for fewer days.");

        var keyHash = Crypto.KeySha256Hex(request.PublicKey);
        var issued = (JsonArray)Files.LoadJson(h.IssuedList, new JsonArray());
        var revoked = ReadRevoked(h).Select(r => r.Serial).ToHashSet();
        foreach (var item in issued)
        {
            var o = item!.AsObject();
            if (o["key_sha256"] is { } known && (string)known! == keyHash)
                throw new SealException("This key has been certified before. A department needs a fresh key: remove the department and ask again.");
            // A second certificate for a department is refused, except as its renewal: a fresh key, asked for in the last days of the one it has.
            var until = Time.ParseIso((string)o["not_after"]!);
            var renewable = RenewableFrom(Time.ParseIso((string)(o["not_before"] ?? o["issued_at"])!), until);
            if (Names.Same((string)o["name"]!, name)
                && !revoked.Contains((string)o["serial"]!) && until > now && now < renewable)
                throw new SealException($"'{name}' already has a working certificate, good until {Time.Day(until)}. It can be renewed from {Time.Day(renewable)}. Withdraw it first if its computer was lost.");
        }

        var org = Names.Parts(ca.SubjectName).Organisation;
        var leafRequest = new CertificateRequest(Names.Build(name, org), request.PublicKey, HashAlgorithmName.SHA256);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid(EmailProtection), new Oid(DocumentSigning) }, true));
        leafRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafRequest.PublicKey, false));
        leafRequest.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(ca, true, false));
        var serial = RandomNumberGenerator.GetBytes(8);
        serial[0] = (byte)((serial[0] & 0x7F) | 0x40);
        // The signature generator overload lets an elliptic curve authority issue for an RSA department key too.
        using var leaf = leafRequest.Create(ca.SubjectName, X509SignatureGenerator.CreateForECDsa(caKey), now.AddMinutes(-5), now.AddDays(days), serial);

        Directory.CreateDirectory(h.IssuedDir);
        var serialText = Crypto.NormSerial(leaf.SerialNumber);
        var path = Path.Combine(h.IssuedDir, $"{Names.Slug(name)}-{serialText}.pem");
        File.WriteAllText(path, leaf.ExportCertificatePem());
        issued.Add(new JsonObject
        {
            ["serial"] = serialText, ["name"] = name, ["issued_at"] = Time.Iso(now), ["key_sha256"] = keyHash,
            ["not_before"] = Time.Iso(leaf.NotBefore), ["not_after"] = Time.Iso(leaf.NotAfter), ["file"] = path
        });
        Files.SaveJson(h.IssuedList, issued);
        return path;
    }

    /// <summary>Withdraws every working certificate of a department (or one by serial). A lost computer is an emergency, so no certificate is left out.</summary>
    /// <param name="lostOn">The first moment the computer may have been in the wrong hands. Seals the authority had on record before then stay good. Can also be given later, for a department that was withdrawn in a hurry.</param>
    public static string Revoke(Home h, string? name, string? serial, string? reason, int listDays, DateTimeOffset now, DateTimeOffset? lostOn = null)
    { NeedCa(h); return InTurn(h, () => RevokeNow(h, name, serial, reason, listDays, now, lostOn)); }

    private static string RevokeNow(Home h, string? name, string? serial, string? reason, int listDays, DateTimeOffset now, DateTimeOffset? lostOn)
    {
        if (lostOn > now) throw new SealException($"{Time.Full(lostOn.Value)} has not come yet. Give the first moment the computer may have been in the wrong hands.");
        if (serial == null && name == null) throw new SealException("Say who to withdraw with --name or --serial.");
        var issued = (JsonArray)Files.LoadJson(h.IssuedList, new JsonArray());
        var matches = issued.Select(i => i!.AsObject()).Where(o =>
            serial != null ? (string)o["serial"]! == Crypto.NormSerial(serial)
            : Names.Same((string)o["name"]!, name)).ToList();
        if (matches.Count == 0) throw new SealException("I found nobody by that description.");
        var entries = KnownRevoked(h);
        var live = matches.Where(o => entries.All(e => e.Serial != (string)o["serial"]!)).ToList();
        var who = (string)matches[0]["name"]!; var kept = 0;
        RevokedEntry From(RevokedEntry e)
        {
            if (lostOn == null) return e;
            var (sha, count) = KeepBefore(h, e.Serial, lostOn.Value); kept += count;
            return e with { LostOn = lostOn, Kept = sha };
        }
        string Kept() => kept == 0 ? $"Nothing it sealed was on record here before {Time.Full(lostOn!.Value)}, so every file it sealed now fails the check." : $"{kept:N0} of its seals {(kept == 1 ? "was" : "were")} on record here before {Time.Full(lostOn!.Value)}. Those files stay good. Everything else it sealed now fails the check.";
        if (live.Count == 0)
        {
            if (lostOn == null) throw new SealException($"'{who}' is already withdrawn.");
            entries = entries.Select(e => matches.Any(o => (string)o["serial"]! == e.Serial) ? From(e) : e).ToList();
            Publish(h, now, listDays, entries);
            return $"'{who}' stays withdrawn, now from {Time.Full(lostOn.Value)}. {Kept()}\n" +
                   $"  A file that was already moved to Rejected can be put back into Incoming, and is checked again.\nCopy {h.Trust} to every checking computer.";
        }
        var text = string.IsNullOrWhiteSpace(reason) ? "withdrawn by the authority" : reason.Trim();
        if (text.Length > 200) text = text[..200];
        foreach (var target in live)
            entries.Add(From(new RevokedEntry((string)target["serial"]!, (string)target["name"]!, now, text)));
        Publish(h, now, listDays, entries);
        return $"Withdrew {live.Count} certificate{(live.Count == 1 ? "" : "s")} of '{(string)live[0]["name"]!}'. {(lostOn != null ? Kept() : "Files they sealed will now fail the check." + (live.Any(o => SealsOf(h, (string)o["serial"]!).Count > 0) ? "\n  If you know the day the computer was lost, what it sealed before can stay good: run this again with --lost-on DAY" : ""))}\nCopy {h.Trust} to every checking computer.";
    }

    public static IEnumerable<string> List(Home h, DateTimeOffset now)
    {
        NeedCa(h);
        var gone = ReadRevoked(h); var revoked = gone.Select(r => r.Serial).ToHashSet();
        var issued = (JsonArray)Files.LoadJson(h.IssuedList, new JsonArray());
        if (issued.Count == 0) yield return "No certificates issued yet.";
        var newest = Working(h, now).GroupBy(c => c.Name, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.MaxBy(c => c.Until)!, StringComparer.OrdinalIgnoreCase);
        foreach (var item in issued)
        {
            var o = item!.AsObject();
            var status = revoked.Contains((string)o["serial"]!) ? "WITHDRAWN" : Time.ParseIso((string)o["not_after"]!) < now ? "EXPIRED" : "ACTIVE";
            var remark = gone.FirstOrDefault(r => r.Serial == (string)o["serial"]!) is { LostOn: { } lost } ? $"   from {Time.Full(lost)}" : "";
            if (status == "ACTIVE" && newest.TryGetValue(NameLetters.Join((string)o["name"]!), out var latest))
            {
                if (latest.Serial != (string)o["serial"]!) status = "RENEWED";
                else if (now >= RenewableFrom(latest.From, latest.Until)) remark = "   RUNS OUT SOON, renew it";
            }
            yield return $"{status,-10}{Display.Safe((string)o["name"]!),-28}good until {Time.Day(Time.ParseIso((string)o["not_after"]!))}   serial {(string)o["serial"]!}{remark}";
        }
        yield return SealsLine(h);
        yield return CopyLine(h, issued.Count);
        yield return ListLine(h, now);
    }

    private static string ListLine(Home h, DateTimeOffset now)
    {
        if (!File.Exists(h.RevokedList)) return "There is no list of withdrawn certificates yet. Run 'authority publish'.";
        try
        {
            var (from, until) = RevocationList.Dates(File.ReadAllText(h.RevokedList));
            // A login item alone proves nothing: the helper counts only while the list really is as young as the helper keeps it.
            var late = now - from > TimeSpan.FromTicks(Math.Min(TimeSpan.FromDays(2).Ticks, (until - from).Ticks / 2));
            var keeper = Boxes.HasAuthorityHelper(h)
                ? late ? $"The authority helper is set up on this computer, but the list was last renewed on {Time.Day(from)}. Start the helper again: sonsetseal authority autostart --install"
                    : "The authority helper on this computer renews it every day."
                : "Nothing renews it by itself yet. On this computer, run once: sonsetseal authority autostart --install";
            return now > until ? $"The list of withdrawn certificates RAN OUT on {Time.Day(until)}, so every check in the company has stopped. Run 'authority publish' now. {keeper}"
                : $"The list of withdrawn certificates is good until {Time.Day(until)}. {keeper}";
        }
        catch (Exception e) when (e is JsonException or InvalidCastException or NullReferenceException or FormatException or ArgumentException or InvalidOperationException)
        { return "The list of withdrawn certificates on this computer cannot be read. Restore the authority folder from a backup."; }
    }
}
