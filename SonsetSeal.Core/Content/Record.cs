using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
namespace SonsetSeal.Content;

/// <summary>What a genuine record says: who sealed which file when, and the description of its content.</summary>
internal sealed record RecordView(CheckDetails Details, string FileSha, long FileSize, string SignerSha, JsonObject? Doc, PictureNote? Picture);
internal sealed record PictureNote(int W, int H, Desc Desc);
/// <summary>Status is RECORD_OK, or the same words the seal check uses for a refusal.</summary>
internal sealed record RecordCheck(string Status, string Reason, RecordView? View);

/// <summary>
/// The company's signed note about the content of one sealed file. The department signs it with its own key at the moment it seals the file.
/// It is not a seal and can never be used as one: what is signed starts with words of its own, which a seal does not have, and the seal check
/// does not read records at all. It holds hashes and a coarse look, never the words or the picture.
/// </summary>
internal static class ContentRecord
{
    private static readonly byte[] Context = "SONSET CONTENT RECORD 1\n"u8.ToArray();
    public const string Kind = "sonset-content-record", Suffix = ".record";
    public const int Version = 1, MaxBytes = 4 << 20;
    /// <summary>The one picture design in use. A record that names any other is refused.</summary>
    public static readonly Design PictureDesign = Design.Parse("g=16,t=8,k=31,m=t,th=4,dc=4,ch=3,w=4");

    private static byte[] ToSign(byte[] canonical) => [.. Context, .. canonical];

    /// <summary>Makes the record for a file that was just sealed. Null with the reason when its content cannot be described.</summary>
    /// <param name="sealedFile">The sealed file. The record is about exactly the bytes its seal covers.</param>
    public static byte[]? Make(string sealedFile, SigningIdentity identity, out string? why)
    {
        var trailer = SealFormat.ReadTrailer(sealedFile) ?? throw new SealException("Only a sealed file can have a content record.");
        var envelope = JsonNode.Parse(trailer.Payload)!; var seal = envelope["signed"]!;
        var signerSha = Crypto.Sha256Hex(identity.Certificate).ToLowerInvariant();
        if ((string)seal["signer_sha256"]! != signerSha) throw new SealException("A content record is signed by the department that sealed the file.");
        var reading = ContentReader.Read(sealedFile, trailer.BodyLength);
        why = reading.Why;
        if (reading.Why != null) return null;
        // Only a file whose seal is this department's own and still fits its bytes gets a record.
        using (var fs = new FileStream(sealedFile, FileMode.Open, FileAccess.Read, FileShare.Read))
            if (SealFormat.HashPrefix(fs, trailer.BodyLength) != (string)seal["file_sha256"]! || !Crypto.Verify(identity.Certificate, Canonical.Bytes(seal), Convert.FromBase64String((string)envelope["signature"]!)))
                throw new SealException("The seal on this file does not fit the file, so no content record was made.");
        var signed = new JsonObject
        {
            ["v"] = Version, ["kind"] = Kind, ["file_sha256"] = (string)seal["file_sha256"]!, ["file_size"] = trailer.BodyLength,
            ["sealed_at"] = (string)seal["sealed_at"]!, ["claims"] = seal["claims"]!.DeepClone(), ["signer_sha256"] = signerSha
        };
        try
        {
            if (reading.Doc != null)
            {
                signed["doc"] = reading.Doc.ToJson();
            }
            else
            {
                var raster = Raster.Make(reading.Picture!);
                var desc = Dsc.Quantise(Dsc.Extract(raster, PictureDesign)); var (pdq, _) = Dsc.Global(raster);
                signed["picture"] = new JsonObject { ["w"] = reading.Picture!.W, ["h"] = reading.Picture.H, ["design"] = PictureDesign.ToString(), ["look"] = Dsc.QHex(pdq), ["d"] = Convert.ToBase64String(Dsc.Pack(desc)) };
            }
        }
        catch (CannotReadException e) { why = e.Message; return null; }
        var data = ToSign(Canonical.Bytes(signed)); var signature = identity.Sign(data);
        if (!Crypto.Verify(identity.Certificate, data, signature)) throw new SealException("This department's key does not match its certificate.");
        var env = new JsonObject { ["signed"] = signed, ["signature"] = Convert.ToBase64String(signature), ["cert"] = identity.Certificate.ExportCertificatePem() };
        if (identity.Chain.Count > 0) env["chain"] = new JsonArray(identity.Chain.Select(c => (JsonNode)JsonValue.Create(c.ExportCertificatePem())!).ToArray());
        var bytes = Encoding.ASCII.GetBytes(env.ToJsonString());
        if (bytes.Length > MaxBytes) { why = "The document is too long for a content record."; return null; }
        return bytes;
    }

    /// <summary>The same questions the seal check asks, in the same order: the signer, the chain, the withdrawn list, the signature, the fields.</summary>
    public static RecordCheck Verify(byte[] bytes, TrustPolicy trust, DateTimeOffset now)
    {
        try { return VerifyInner(bytes, trust, now); }
        catch (Exception e) when (e is not OutOfMemoryException) { return new("DAMAGED", "The company's record cannot be read.", null); }
    }

    private static RecordCheck VerifyInner(byte[] bytes, TrustPolicy trust, DateTimeOffset now)
    {
        if (bytes.Length > MaxBytes) return new("DAMAGED", "The company's record cannot be read.", null);
        using var json = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 16 });
        var env = json.RootElement; Canonical.Of(env);   // refuses a name written twice, so nobody can show one thing and sign another
        var signed = env.GetProperty("signed");
        if (signed.GetProperty("v").GetInt32() != Version || signed.GetProperty("kind").GetString() != Kind) return new("DAMAGED", "The company's record is in a form this check does not know.", null);
        var fileSha = signed.GetProperty("file_sha256").GetString()!; var signerSha = signed.GetProperty("signer_sha256").GetString()!;
        if (!Regex.IsMatch(fileSha, "^[0-9a-f]{64}\\z") || !Regex.IsMatch(signerSha, "^[0-9a-f]{64}\\z")) return new("DAMAGED", "The company's record cannot be read.", null);
        var claims = signed.GetProperty("claims").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!);
        var sealedAt = Time.ParseIso(signed.GetProperty("sealed_at").GetString()!);
        var chain = env.TryGetProperty("chain", out var ce) ? ce.EnumerateArray().Select(c => c.GetString()!).ToList() : [];
        if (chain.Count > 8) return new("DAMAGED", "The company's record carries more certificates than any real one does.", null);
        if (sealedAt > now + TimeSpan.FromMinutes(5)) return new("NOT_TRUSTED", "The record is dated in the future, so it cannot be right.", null);
        using var leaf = X509Certificate2.CreateFromPem(env.GetProperty("cert").GetString()!);
        var extras = new X509Certificate2Collection(); foreach (var pem in chain) extras.Add(X509Certificate2.CreateFromPem(pem));
        if (!string.Equals(signerSha, Crypto.Sha256Hex(leaf), StringComparison.OrdinalIgnoreCase)) return new("SEAL_BROKEN", "The signing certificate was swapped after the record was made.", null);
        if (Checker.VerifyChain(leaf, extras, trust, sealedAt, out var root) is { } cp) return new(cp.Status, cp.Reason.Replace("The seal was", "The record was").Replace("the file says it was sealed", "the record says the file was sealed"), null);
        if (Checker.SigningProblem(leaf) is { } usage) return new("NOT_TRUSTED", usage, null);
        var (cn, org) = Names.Parts(leaf.SubjectName);
        if (!trust.UseSystem)
        {
            if (trust.Problem != null) return new("CANNOT_CONFIRM", trust.Problem + " Without it nobody can tell whether the signer was withdrawn.", null);
            if (trust.Revoked.TryGetValue(Crypto.NormSerial(leaf.SerialNumber), out var entry))
                return new("REVOKED", $"{Display.Safe(cn)} was withdrawn as a signer on {Time.Day(entry.RevokedAt)} ({Display.Safe(entry.Reason)}).", null);
        }
        if (!Crypto.Verify(leaf, ToSign(Encoding.ASCII.GetBytes(Canonical.Of(signed))), Convert.FromBase64String(env.GetProperty("signature").GetString()!)))
            return new("SEAL_BROKEN", "The company's record was altered, so it no longer matches its signer.", null);
        if (Fields.StrictProblem(claims) is { } rules) return new("NOT_TRUSTED", "The record is genuine, but its fields break the rules. " + rules, null);

        JsonObject? doc = signed.TryGetProperty("doc", out var de) ? (JsonObject)JsonNode.Parse(de.GetRawText())! : null;
        PictureNote? picture = null;
        if (signed.TryGetProperty("picture", out var pe))
        {
            if (pe.GetProperty("design").GetString() != PictureDesign.ToString()) return new("DAMAGED", "The company's record describes the picture in a way this check does not know.", null);
            picture = new(pe.GetProperty("w").GetInt32(), pe.GetProperty("h").GetInt32(), Dsc.Unpack(PictureDesign, Convert.FromBase64String(pe.GetProperty("d").GetString()!)));
            if (picture.W < 1 || picture.H < 1) return new("DAMAGED", "The company's record cannot be read.", null);
        }
        if ((doc == null) == (picture == null)) return new("DAMAGED", "The company's record cannot be read.", null);
        var (icn, iorg) = Names.Parts(leaf.IssuerName);
        var details = new CheckDetails(cn ?? "unknown", org, icn ?? "unknown", iorg, Crypto.ShortFingerprint(root ?? leaf), sealedAt, leaf.NotAfter, Fields.InOrder(claims).ToList(), "");
        return new("RECORD_OK", "The company's record is genuine.", new(details, fileSha, signed.GetProperty("file_size").GetInt64(), signerSha, doc, picture));
    }
}
