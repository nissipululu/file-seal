using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace SonsetSeal;

/// <summary>
/// What a department tells the issuing department about its seals: only their fingerprints, signed with its own key. No file, no file name and no field is in a note.
/// The authority writes down when it first saw each one. If the department's computer is lost later, the files sealed before that day can stay good.
/// The date inside a seal cannot serve for this, because whoever has the computer can write any date.
/// </summary>
internal static class SealNotes
{
    public const int MaxBytes = 256 << 10;
    /// <summary>How many seals one note holds before the next one is begun. Tests make it small.</summary>
    internal static int Most = MostRead;
    private const int MostRead = 1000;
    private const string Kind = "sonset-seals-made";
    private static readonly byte[] Use = "SONSET SEALS MADE 1\n"u8.ToArray();
    internal static readonly Regex NameRule = new("^[0-9A-F]{2,64}-[0-9]{8}-[0-9]{1,4}\\.json\\z"), IdRule = new("^[0-9a-f]{64}\\z");
    /// <summary>How often a box may bring its notes to the share. Tests bring them every time.</summary>
    internal static TimeSpan Every = TimeSpan.FromSeconds(15);
    private static readonly ConcurrentDictionary<string, string> Sent = new(StringComparer.Ordinal);

    public static string Local(Home home) => Path.Combine(home.Root, "seal-notes");
    public static string Shared(string share) => Path.Combine(share, "Requests", "Seals");

    /// <summary>The name of one seal: the fingerprint of everything its signature covers, so of the file, the fields, the date and the signer together.</summary>
    public static string Id(byte[] signedCanon) => Crypto.Sha256Hex(signedCanon).ToLowerInvariant();

    private static byte[] ToSign(JsonObject signed) => [.. Use, .. Canonical.Bytes(signed)];

    /// <summary>Adds the seal of a file that was just sealed to today's note. A note is signed anew each time it grows.</summary>
    public static void Add(Home home, string sealedFile, SigningIdentity identity, DateTimeOffset now)
    {
        var trailer = SealFormat.ReadTrailer(sealedFile) ?? throw new SealException("The sealed file carries no seal.");
        var id = Id(Canonical.Bytes(JsonNode.Parse(trailer.Payload)!["signed"]!)); var cert = identity.Certificate;
        Files.MakeSecretDir(Local(home));
        InTurn(home, () =>
        {
            for (var n = 1; ; n++)
            {
                var path = Path.Combine(Local(home), $"{Crypto.NormSerial(cert.SerialNumber)}-{now.UtcDateTime:yyyyMMdd}-{n}.json");
                // A note of its own that cannot be read is left alone, and the next one is begun.
                List<string> ids = [];
                if (File.Exists(path)) { if (Read(File.ReadAllBytes(path)) is not { } before) continue; before.Cert.Dispose(); ids = before.Ids; }
                if (ids.Contains(id)) return 0;
                if (ids.Count >= Most) continue;
                ids.Add(id);
                var signed = new JsonObject { ["v"] = 1, ["kind"] = Kind, ["signer_sha256"] = Crypto.Sha256Hex(cert).ToLowerInvariant(), ["seals"] = new JsonArray(ids.Select(i => (JsonNode)JsonValue.Create(i)!).ToArray()) };
                var signature = Convert.ToBase64String(identity.Sign(ToSign(signed)));
                Files.WriteAtomic(path, new JsonObject { ["signed"] = signed, ["signature"] = signature, ["cert"] = cert.ExportCertificatePem() }.ToJsonString());
                return 0;
            }
        });
    }

    /// <summary>Brings new notes to the company share. Null when the share did not answer; they wait for the next time.</summary>
    public static int? Send(Home home, string share, TimeSpan notSoonerThan)
    {
        string[] Waiting() => Directory.Exists(Local(home)) ? Directory.GetFiles(Local(home), "*.json").Where(f => NameRule.IsMatch(Path.GetFileName(f)) && Sent.GetValueOrDefault(f) != Sig(f)).Order(StringComparer.Ordinal).ToArray() : [];
        if (Waiting().Length == 0) return 0;
        return Content.RecordStore.Within("notes|" + home.Root, notSoonerThan, () =>
        {
            // Never made here: a share that is not connected can be an empty place on this computer.
            if (!Directory.Exists(Path.Combine(share, "Requests"))) return null;
            Directory.CreateDirectory(Shared(share)); var sent = 0; var today = DateTime.UtcNow.ToString("yyyyMMdd", System.Globalization.CultureInfo.InvariantCulture);
            foreach (var file in Waiting())
            {
                var (sig, bytes) = InTurn(home, () => (Sig(file), File.ReadAllBytes(file)));
                Files.WriteAtomic(Path.Combine(Shared(share), Path.GetFileName(file)), bytes);
                Sent[file] = sig; sent++;
            }
            // Only the note of the last days can still grow. The others are in the share now and are not needed here.
            foreach (var old in Directory.GetFiles(Local(home), "*.json").Where(f => Sent.GetValueOrDefault(f) == Sig(f) && string.CompareOrdinal(Path.GetFileName(f).Split('-') is { Length: 3 } p ? p[1] : "9", today) < 0 && File.GetLastWriteTimeUtc(f) < DateTime.UtcNow.AddDays(-2))) File.Delete(old);
            return sent;
        });
    }

    private static string Sig(string file) { var f = new FileInfo(file); return f.Exists ? $"{f.Length}:{f.LastWriteTimeUtc.Ticks}" : ""; }

    private static T InTurn<T>(Home home, Func<T> work) => Files.Locked(Path.Combine(Local(home), "notes.lock"), "Another copy of this program is writing its notes right now. Try again in a moment.", work);

    /// <summary>The seals in a note and the certificate that signed them, or null when it is not a genuine note. Whether the company issued the certificate is for the caller to say.</summary>
    public static (X509Certificate2 Cert, List<string> Ids)? Read(byte[] bytes)
    {
        X509Certificate2? cert = null;
        try
        {
            if (bytes.Length > MaxBytes) return null;
            using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 8 }); Canonical.Of(doc.RootElement);   // refuses a name written twice
            var o = JsonNode.Parse(bytes)!; var signed = o["signed"]!.AsObject();
            if ((int)signed["v"]! != 1 || (string)signed["kind"]! != Kind) return null;
            var ids = signed["seals"]!.AsArray().Select(i => (string)i!).ToList();
            cert = X509Certificate2.CreateFromPem((string)o["cert"]!);
            if (ids.Count is > 0 and <= MostRead && ids.All(i => IdRule.IsMatch(i)) && (string)signed["signer_sha256"]! == Crypto.Sha256Hex(cert).ToLowerInvariant()
                && Crypto.Verify(cert, ToSign(signed), Convert.FromBase64String((string)o["signature"]!))) return (cert, ids);
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or FormatException or ArgumentException or NullReferenceException or InvalidCastException or CryptographicException or SealException) { }
        cert?.Dispose();
        return null;
    }
}
