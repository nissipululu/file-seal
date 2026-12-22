using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;

namespace SonsetSeal;

public static class Sealer
{
    /// <summary>Seal format version 2: the signature also covers which certificate signed, and the fields follow strict rules.</summary>
    public const int Version = 2;

    /// <summary>What the sealed copy is called: Lease.sealed.pdf when the file can hold a seal itself, Report.csv.sealed.zip when it travels in a ZIP (see Carrier).</summary>
    public static string DefaultOut(string src)
    {
        var full = Path.GetFullPath(src);
        // A file that cannot be looked at now cannot be sealed either, and Seal says so in its own words.
        try { using var fs = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read); if (!Carrier.HoldsSeal(fs, 0, fs.Length)) return full + ".sealed" + Carrier.Ending; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        return Path.Combine(Path.GetDirectoryName(full)!, Path.GetFileNameWithoutExtension(full) + ".sealed" + Path.GetExtension(full));
    }

    private static string Resolve(string path)
    {
        var full = Path.GetFullPath(path);
        try { return new FileInfo(full).ResolveLinkTarget(true)?.FullName ?? full; }
        catch (IOException) { return full; }
    }

    /// <summary>True when two paths name the same file, including by letter case (a Mac disk ignores case) and through links.</summary>
    private static bool SameFile(string a, string b) =>
        string.Equals(Path.GetFullPath(a), Path.GetFullPath(b), StringComparison.OrdinalIgnoreCase)
        || string.Equals(Resolve(a), Resolve(b), StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Writes a new sealed copy and never touches the original. The signature covers the file's fingerprint, the fields and
    /// the signing certificate together, so changing any of them breaks the check. <paramref name="sealedAt"/> is only for tests.
    /// The answer is where the copy really is: a file that travels in a ZIP gets that ending, whatever name was asked for.
    /// </summary>
    public static string Seal(string src, SigningIdentity identity, IReadOnlyDictionary<string, string> fields, string? outPath = null,
        bool replace = false, bool force = false, DateTimeOffset? sealedAt = null)
    {
        if (!File.Exists(src)) throw new SealException($"I cannot find the file {src}.");
        var claims = Fields.Validate(fields);
        var when = sealedAt ?? Time.Now();
        var cert = identity.Certificate;
        if (sealedAt == null && !(cert.NotBefore <= when && when <= cert.NotAfter))
            throw new SealException(when > cert.NotAfter ? $"The certificate of {Names.Parts(cert.SubjectName).Common} ran out on {Time.Day(cert.NotAfter)}, so it cannot seal until it is renewed."
                : $"The certificate of {Names.Parts(cert.SubjectName).Common} only begins on {Time.Day(cert.NotBefore)}. Check the date on this computer.");

        var output = Path.GetFullPath(outPath ?? DefaultOut(src));
        void Free()
        {
            if (SameFile(output, src)) throw new SealException("I never overwrite the original file. Pick a different --out.");
            if (File.Exists(output) && !force) throw new SealException($"{output} already exists. Use --force to replace it.");
        }
        Free();

        // A short, fresh, private temporary name in the output's own folder: it cannot be planted in advance, nobody else can read it while it is
        // written, and it never pushes a long file name over the limit.
        var temp = Path.Combine(Path.GetDirectoryName(output)!, "." + Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant() + ".part");
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.ReadWrite, Share = FileShare.None };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        try
        {
            // The original is read once: the same bytes are fingerprinted and copied, so a file that changes meanwhile cannot end up with a seal for other bytes.
            using (var input = new FileStream(src, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var o = new FileStream(temp, options))
            {
                var existing = SealFormat.ReadTrailer(input);
                if (existing != null && !replace) throw new SealException("This file already carries a seal. Use --replace to strip it and seal again.");
                var bodyLength = existing?.BodyLength ?? input.Length;

                // A ZIP this program made is opened up first when it is sealed again, so its file is never carried twice.
                var inner = existing == null ? null : Carrier.Open(input, bodyLength);
                var (from, length) = inner == null ? (0, bodyLength) : (inner.From, inner.Length);
                var carried = !Carrier.HoldsSeal(input, from, length);
                if (carried && !output.EndsWith(Carrier.Ending, StringComparison.OrdinalIgnoreCase)) { output += Carrier.Ending; Free(); }

                string fingerprint; var room = 0;
                if (carried)
                {
                    room = Room(identity, claims, when) + SealFormat.TrailerFixed;
                    if (room > Carrier.MaxComment) throw new SealException("This department's certificates are too long to seal this kind of file.");
                    var program = !OperatingSystem.IsWindows() && File.GetUnixFileMode(src).HasFlag(UnixFileMode.UserExecute);
                    Carrier.Write(input, from, length, inner?.Name ?? Carrier.SafeName(Path.GetFileName(src)), File.GetLastWriteTime(src), program, room, o);
                    // The original was read once, into this program's own private file. What is fingerprinted is that file.
                    o.Flush(); bodyLength = o.Length; fingerprint = SealFormat.HashPrefix(o, bodyLength); o.Seek(0, SeekOrigin.End);
                }
                else using (var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
                {
                    bodyLength = length;
                    input.Seek(from, SeekOrigin.Begin);
                    var buffer = new byte[1 << 20];
                    for (var remaining = bodyLength; remaining > 0;)
                    {
                        var read = input.Read(buffer, 0, (int)Math.Min(buffer.Length, remaining));
                        if (read == 0) throw new SealException("The file changed while I was sealing it.");
                        hash.AppendData(buffer, 0, read);
                        o.Write(buffer, 0, read);
                        remaining -= read;
                    }
                    fingerprint = Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
                }

                var signed = Signed(fingerprint, bodyLength, when, claims, cert);
                var canon = Canonical.Bytes(signed);
                var signature = identity.Sign(canon);
                if (!Crypto.Verify(cert, canon, signature)) throw new SealException("This department's key does not match its certificate, so I did not seal.");

                var payload = Envelope(signed, signature, identity);
                // The ZIP already says how long its comment is, so the seal is filled up with spaces to exactly that.
                if (carried) payload = payload.PadRight(room - SealFormat.TrailerFixed);
                if (carried && payload.Length != room - SealFormat.TrailerFixed) throw new SealException("The seal did not fit where it was meant to go, so nothing was sealed.");
                o.Write(SealFormat.BuildTrailer(Encoding.ASCII.GetBytes(payload)));
                o.Flush(true);
            }
            Files.CopyMode(src, temp);
            try { File.Move(temp, output, overwrite: force); }
            catch (IOException) when (File.Exists(output) && !force) { throw new SealException($"{output} already exists. Use --force to replace it."); }
        }
        catch (Exception e)
        {
            try { File.Delete(temp); } catch (IOException) { }
            if (e is PathTooLongException) throw new SealException("The file name is too long for the folder it would be sealed into.");
            throw;
        }
        return output;
    }

    private static JsonObject Signed(string fingerprint, long size, DateTimeOffset when, List<KeyValuePair<string, string>> claims, X509Certificate2 cert)
    {
        var claimNode = new JsonObject();
        foreach (var (key, value) in claims) claimNode[key] = value;
        return new JsonObject
        {
            ["v"] = Version, ["file_sha256"] = fingerprint, ["file_size"] = size,
            ["sealed_at"] = Time.Iso(when), ["claims"] = claimNode, ["signer_sha256"] = Crypto.Sha256Hex(cert).ToLowerInvariant()
        };
    }

    private static string Envelope(JsonObject signed, byte[] signature, SigningIdentity identity)
    {
        var envelope = new JsonObject
        {
            ["signed"] = signed, ["signature"] = Convert.ToBase64String(signature), ["cert"] = identity.Certificate.ExportCertificatePem()
        };
        if (identity.Chain.Count > 0)
        {
            var chain = new JsonArray();
            foreach (var c in identity.Chain) chain.Add(JsonValue.Create(c.ExportCertificatePem()));
            envelope["chain"] = chain;
        }
        return envelope.ToJsonString();
    }

    /// <summary>The longest the block of a seal can get. A signature is a few bytes longer or shorter each time, and a plus sign in it takes up six characters.</summary>
    private static int Room(SigningIdentity identity, List<KeyValuePair<string, string>> claims, DateTimeOffset when)
    {
        using var ec = identity.Certificate.GetECDsaPublicKey(); using var rsa = identity.Certificate.GetRSAPublicKey();
        var longest = ec != null ? 2 * ((ec.KeySize + 7) / 8 + 1) + 7 : (rsa?.KeySize ?? 16384) / 8;
        return Envelope(Signed(new string('0', 64), long.MaxValue, when, claims, identity.Certificate), [], identity).Length + 6 * ((longest + 2) / 3 * 4);
    }
}
