using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;

namespace SonsetSeal;

/// <summary>Who signs a file. The secret key never leaves its home (the computer's own store, or a key file in tests).</summary>
public abstract class SigningIdentity
{
    public abstract X509Certificate2 Certificate { get; }
    public virtual IReadOnlyList<X509Certificate2> Chain => [];
    public abstract byte[] Sign(byte[] data);
}

/// <summary>A key held in memory or a file, with its certificate. Used by tests and by the key file option.</summary>
public sealed class KeyIdentity(X509Certificate2 certificate, AsymmetricAlgorithm key, IEnumerable<X509Certificate2>? chain = null) : SigningIdentity
{
    private readonly List<X509Certificate2> _chain = chain?.ToList() ?? [];
    public override X509Certificate2 Certificate { get; } = certificate;
    public override IReadOnlyList<X509Certificate2> Chain => _chain;

    public override byte[] Sign(byte[] data) => key switch
    {
        ECDsa ec => Crypto.SignEc(ec, data),
        RSA rsa => Crypto.SignRsa(rsa, data),
        _ => throw new SealException("That kind of key cannot sign.")
    };
}

/// <summary>
/// A key and certificate that already sit in the user's own certificate store, for example one that
/// a company's Active Directory Certificate Services handed out automatically. Mode B. Not proven on
/// a real AD CS yet.
/// </summary>
public sealed class StoreCertIdentity : SigningIdentity
{
    private readonly X509Certificate2 _cert;
    private readonly List<X509Certificate2> _chain = [];

    private StoreCertIdentity(X509Certificate2 cert) { _cert = cert; }
    public override X509Certificate2 Certificate => _cert;
    public override IReadOnlyList<X509Certificate2> Chain => _chain;

    public static StoreCertIdentity FromStore(string thumbprint)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly);
        var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint.Replace(" ", ""), false);
        if (found.Count != 1) throw new SealException("I cannot find that certificate in this computer's store.");
        var identity = new StoreCertIdentity(found[0]);
        if (!found[0].HasPrivateKey) throw new SealException("That certificate has no key on this computer, so it cannot seal.");
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true; // sealing never makes this computer go and fetch anything
        chain.Build(found[0]);
        for (var i = 1; i < chain.ChainElements.Count - 1; i++)
            identity._chain.Add(X509CertificateLoader.LoadCertificate(chain.ChainElements[i].Certificate.RawData));
        return identity;
    }

    public override byte[] Sign(byte[] data)
    {
        using var ec = _cert.GetECDsaPrivateKey();
        if (ec != null) return Crypto.SignEc(ec, data);
        using var rsa = _cert.GetRSAPrivateKey();
        if (rsa != null) return Crypto.SignRsa(rsa, data);
        throw new SealException("That certificate's key is not a kind that can sign here.");
    }
}

/// <summary>
/// The department's key lives in the computer's own protected store (Keychain on a Mac, the user's
/// certificate store on Windows). It is kept as a key that cannot be exported, so it cannot be copied
/// off the computer, and it unlocks with the person's normal login: no password, no prompt.
/// </summary>
internal static class OsKeyStore
{
    public static string Persist(ECDsa key, string label, DateTimeOffset now)
    {
        var request = new CertificateRequest(Names.Build($"Sonset seal key for {label}", null), key, HashAlgorithmName.SHA256);
        using var vessel = request.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(30));
        var password = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24));
        var image = vessel.Export(X509ContentType.Pfx, password);
        using var imported = X509CertificateLoader.LoadPkcs12(image, password, X509KeyStorageFlags.PersistKeySet);
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        if (store.Certificates.Find(X509FindType.FindByThumbprint, imported.Thumbprint, false).Count == 0) store.Add(imported);
        return imported.Thumbprint;
    }

    public static X509Certificate2? Find(string thumbprint)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly);
        var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
        return found.Count == 1 ? found[0] : null;
    }

    public static void Remove(string thumbprint)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        foreach (var c in store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false))
        {
            if (OperatingSystem.IsWindows()) DeleteWindowsKey(c);
            store.Remove(c);
        }
    }

    /// <summary>On Windows, removing the certificate leaves its persisted key behind; the key has to be deleted itself. Not tried on Windows yet.</summary>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void DeleteWindowsKey(X509Certificate2 certificate)
    {
        try
        {
            using var key = certificate.GetECDsaPrivateKey();
            if (key is ECDsaCng cng) cng.Key.Delete();
        }
        catch (Exception e) when (e is CryptographicException or NotSupportedException) { /* the certificate is removed regardless */ }
    }
}

internal sealed class OsKeyIdentity(X509Certificate2 certificate, string thumbprint) : SigningIdentity
{
    public override X509Certificate2 Certificate { get; } = certificate;

    public override byte[] Sign(byte[] data)
    {
        using var vessel = OsKeyStore.Find(thumbprint)
            ?? throw new SealException("This department's key is not in this computer's store any more. Ask the issuing department for a new certificate.");
        using var key = vessel.GetECDsaPrivateKey() ?? throw new SealException("This department's key cannot be used on this computer.");
        return Crypto.SignEc(key, data);
    }
}

/// <summary>
/// A department makes its own key and a request. Only the request travels to the issuing department;
/// the certificate comes back public. Sonset never sees any of it.
/// </summary>
public static class Department
{
    private static string Dir(Home h, string slug) => Path.Combine(h.Departments, slug);

    private static JsonObject Identity(Home h, string slug)
    {
        var path = Path.Combine(Dir(h, slug), "identity.json");
        if (!File.Exists(path)) throw new SealException($"There is no department '{slug}' on this computer. Run 'department request' first.");
        return (JsonObject)JsonNode.Parse(File.ReadAllText(path))!;
    }

    /// <summary>Where the certificate and a key file are. A renewal writes new files and then changes these names in one step, so the two always belong together.</summary>
    private static string CertPath(Home h, string slug, JsonObject identity) => Path.Combine(Dir(h, slug), (string?)identity["cert_file"] ?? "cert.pem");
    private static string KeyPath(Home h, string slug, JsonObject identity) => Path.Combine(Dir(h, slug), (string?)identity["key_file"] ?? "key.pem");

    /// <summary>The folder name this department has here. One that an older version of the program made keeps the name it was given then.</summary>
    private static string SlugOf(Home h, string name)
    {
        var slug = Names.Slug(name);
        return !Directory.Exists(Dir(h, slug)) && Names.OlderSlug(name) is { } older && File.Exists(Path.Combine(Dir(h, older), "identity.json"))
            && Names.Same((string?)Identity(h, older)["name"], name) ? older : slug;
    }

    private static string ResolveSlug(Home h, string? nameOrSlug)
    {
        if (!Directory.Exists(h.Departments)) throw new SealException("No department is set up on this computer. Run 'department request' first.");
        var all = Directory.GetDirectories(h.Departments).Select(Path.GetFileName).Where(n => n != null).Select(n => n!).ToList();
        if (nameOrSlug != null)
        {
            // The name comes first. The folder's own name, which 'department list' does not show but a script may know, is taken only when no department is called that.
            var slug = SlugOf(h, nameOrSlug);
            return all.Contains(slug) ? slug : all.Contains(nameOrSlug) ? nameOrSlug : throw new SealException($"There is no department '{nameOrSlug}' on this computer.");
        }
        if (all.Count == 1) return all[0];
        throw new SealException(all.Count == 0 ? "No department is set up on this computer." : "More than one department is set up here. Say which with --department.");
    }

    public static string Request(Home h, string name, bool keyFile, DateTimeOffset now)
    {
        name = Names.CleanStrict(name, "department name");
        var slug = SlugOf(h, name);
        var dir = Dir(h, slug);
        if (Directory.Exists(dir)) throw new SealException($"A department called '{name}' is already set up here.");
        // Only the Mac Keychain and the Windows certificate store are a protected place for a key. Anywhere else the key would be a plain file.
        if (!keyFile && !OperatingSystem.IsMacOS() && !OperatingSystem.IsWindows())
            throw new SealException("This computer has no protected key store the tool can use. Add --key-file to keep the key in a file in the settings folder.");
        Files.MakeSecretDir(h.Departments);
        Files.MakeSecretDir(dir);
        try { MakeKey(dir, name, keyFile, "key.pem", "request.csr.pem", "identity.json", new JsonObject { ["name"] = name, ["slug"] = slug, ["created"] = Time.Iso(now), ["storage"] = keyFile ? "file" : "os" }, now); }
        catch { Directory.Delete(dir, true); throw; }
        var requestPath = Path.Combine(dir, "request.csr.pem");
        return $"Made the key for '{name}' and kept it " + (keyFile ? "in a key file here." : "in this computer's protected store. It cannot be copied off.") + "\n" +
               $"  Send this request to the issuing department. It holds no secret: {requestPath}\n" +
               $"  Tell the issuing department this key fingerprint, in person or by phone, when you ask them to approve: {RequestKeyFingerprint(h, name)}\n" +
               "  When the certificate comes back, run 'department install'.";
    }

    /// <summary>Makes a key and a request for it, and writes down where the key is. A step that fails must not leave a key behind in the computer's store.</summary>
    private static void MakeKey(string dir, string name, bool keyFile, string keyName, string requestName, string noteName, JsonObject note, DateTimeOffset now)
    {
        string? stored = null;
        try
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var csr = new CertificateRequest(Names.Build(name, null), key, HashAlgorithmName.SHA256).CreateSigningRequest();
            if (keyFile)
            {
                Files.WriteSecret(Path.Combine(dir, keyName), key.ExportPkcs8PrivateKeyPem());
                if (keyName != "key.pem") note["key_file"] = keyName;
            }
            else note["key_thumbprint"] = stored = OsKeyStore.Persist(key, name, now);
            Files.WriteAtomic(Path.Combine(dir, requestName), PemEncoding.WriteString("CERTIFICATE REQUEST", csr) + "\n");
            Files.SaveJson(Path.Combine(dir, noteName), note);
        }
        catch
        {
            if (stored != null) try { OsKeyStore.Remove(stored); } catch (Exception e) when (e is CryptographicException or IOException) { }
            throw;
        }
    }

    /// <summary>The fingerprint of the key in this department's own request, for the department to tell the issuing department so the right key is approved.</summary>
    public static string RequestKeyFingerprint(Home h, string name) => KeyOfRequest(Path.Combine(Dir(h, SlugOf(h, name)), "request.csr.pem"), name);

    private static string KeyOfRequest(string path, string name)
    {
        if (!File.Exists(path)) throw new SealException($"There is no request for '{name}' on this computer.");
        var request = CertificateRequest.LoadSigningRequest(Convert.FromBase64String(string.Concat(File.ReadAllLines(path).Where(l => !l.StartsWith("-----")))), HashAlgorithmName.SHA256);
        return Crypto.GroupedFingerprint(Crypto.KeySha256Hex(request.PublicKey));
    }

    private static X509Certificate2 ReadCert(byte[] bytes)
    {
        var text = Encoding.ASCII.GetString(bytes);
        try { return text.Contains("-----BEGIN") ? X509Certificate2.CreateFromPem(text) : X509CertificateLoader.LoadCertificate(bytes); }
        catch (Exception e) when (e is CryptographicException or System.Formats.Asn1.AsnContentException or ArgumentException)
        { throw new SealException("I cannot read that certificate file."); }
    }

    /// <summary>True when the certificate was issued by the given authority certificate, judged on the given day and offline.</summary>
    internal static bool IssuedBy(X509Certificate2 leaf, X509Certificate2 authority, DateTimeOffset now)
    {
        using var chain = new X509Chain();
        var policy = chain.ChainPolicy;
        policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        policy.CustomTrustStore.Add(authority);
        policy.RevocationMode = X509RevocationMode.NoCheck;
        policy.DisableCertificateDownloads = true;
        policy.VerificationTime = now.LocalDateTime;
        return chain.Build(leaf);
    }

    /// <param name="issuer">When given, the certificate must have been issued by it. A certificate that arrives through a shared folder is always checked this way.</param>
    public static string Install(Home h, string? nameOrSlug, byte[] certFile, X509Certificate2? issuer = null, DateTimeOffset? on = null)
    {
        return InstallAt(h, ResolveSlug(h, nameOrSlug), certFile, issuer, on ?? Time.Now());
    }

    private static string InstallAt(Home h, string slug, byte[] certFile, X509Certificate2? issuer, DateTimeOffset now) => InTurn(h, slug, () => InstallNow(h, slug, certFile, issuer, now));

    private static string InstallNow(Home h, string slug, byte[] certFile, X509Certificate2? issuer, DateTimeOffset now)
    {
        var identity = Identity(h, slug);
        using var cert = ReadCert(certFile);
        var certKey = cert.PublicKey.ExportSubjectPublicKeyInfo();
        bool Fits(string storage, JsonObject where)
        {
            if (storage == "file")
            {
                using var key = ECDsa.Create();
                key.ImportFromPem(File.ReadAllText(KeyPath(h, slug, where)));
                return key.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(certKey);
            }
            using var vessel = OsKeyStore.Find((string)where["key_thumbprint"]!);
            return vessel != null ? vessel.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(certKey)
                : ReferenceEquals(where, identity) && Renewal(h, slug, identity) == null ? throw new SealException("This department's key is not in this computer's store.") : false;
        }
        var kept = (string)identity["storage"]!;
        var renewal = Fits(kept, identity) ? null : Renewal(h, slug, identity) is { } asked && Fits(kept, asked) ? asked
            : throw new SealException("That certificate was not made for this department's key.");
        // The public key is public: anyone could get a certificate for it from some other authority. The name and the issuer have to be right too.
        if (!string.Equals(NameLetters.Join(Names.Parts(cert.SubjectName).Common ?? ""), NameLetters.Join((string)identity["name"]!), StringComparison.Ordinal))
            throw new SealException("That certificate is for a different department name.");
        if (issuer != null && !IssuedBy(cert, issuer, now))
            throw new SealException("That certificate was not issued by the authority this department was told to trust.");
        identity["installed"] = true;
        if (renewal == null) Files.WriteAtomic(CertPath(h, slug, identity), cert.ExportCertificatePem());
        else
        {
            if (cert.NotAfter <= now) throw new SealException($"That certificate already ran out on {Time.Day(cert.NotAfter)}.");
            Clear(h, slug, identity);   // what an earlier renewal left to remove, or its key would be forgotten in the computer's store
            // The old key and certificate are only written down as finished here. They go the next time this department is looked at, so a file that is being
            // sealed at this moment is not left without its key.
            identity["finished"] = new JsonObject { ["key_thumbprint"] = (string?)identity["key_thumbprint"], ["key_file"] = kept == "file" ? Path.GetFileName(KeyPath(h, slug, identity)) : null, ["cert_file"] = Path.GetFileName(CertPath(h, slug, identity)) };
            identity["cert_file"] = "cert-" + Crypto.NormSerial(cert.SerialNumber) + ".pem";
            Files.WriteAtomic(CertPath(h, slug, identity), cert.ExportCertificatePem());
            foreach (var at in new[] { "key_thumbprint", "key_file" }) if (renewal[at] is { } place) identity[at] = (string)place!;
        }
        Files.SaveJson(Path.Combine(Dir(h, slug), "identity.json"), identity);   // the one step that switches from the old key to the new one
        if (renewal != null)
        {
            File.Move(Path.Combine(Dir(h, slug), "renewal.csr.pem"), Path.Combine(Dir(h, slug), "request.csr.pem"), true);
            File.Delete(Path.Combine(Dir(h, slug), "renewal.json"));
        }
        var (cn, org) = Names.Parts(cert.SubjectName);
        return $"Installed the certificate for '{Display.Safe(Names.Label(cn, org))}', good until {Time.Day(cert.NotAfter)}. This department can seal files now.";
    }

    public static bool Exists(Home h, string name) => File.Exists(Path.Combine(Dir(h, SlugOf(h, name)), "identity.json"));

    public static bool HasCertificate(Home h, string name) => Exists(h, name) && SlugOf(h, name) is var slug && File.Exists(CertPath(h, slug, Identity(h, slug)));

    // ------------------------------------------------------------------------------ a new certificate before the old one runs out

    /// <param name="From">The first and the last moment of the certificate this department seals with now.</param>
    /// <param name="Due">It is time for a new one: the last thirty days (the last third of a shorter one), or already past them.</param>
    /// <param name="Key">The fingerprint of the new key, for the issuing department to approve. Null when no new key was made yet.</param>
    /// <param name="Sent">The request is in the company share.</param>
    /// <param name="Installed">The new certificate arrived and is in use since this look.</param>
    /// <param name="Told">Which of the reminders the person already had, so a standing matter is not announced at every login.</param>
    public sealed record RenewalState(DateTimeOffset From, DateTimeOffset Until, bool Due, string? Key, bool Sent, bool Installed, string? Problem, string Told)
    {
        public bool CanSeal(DateTimeOffset now) => From <= now && now <= Until;
    }

    private static T InTurn<T>(Home h, string slug, Func<T> work) =>
        Files.Locked(Path.Combine(Dir(h, slug), "department.lock"), "Another copy of this program is working with this department right now. Try again in a moment.", work);

    /// <summary>The new key that waits for its certificate, or null. Notes of a renewal that already happened (the program was stopped at that moment) do not count.</summary>
    private static JsonObject? Renewal(Home h, string slug, JsonObject identity)
    {
        var path = Path.Combine(Dir(h, slug), "renewal.json");
        if (!File.Exists(path) || !File.Exists(Path.Combine(Dir(h, slug), "renewal.csr.pem"))) return null;
        var o = (JsonObject)JsonNode.Parse(File.ReadAllText(path))!;
        return new[] { "key_thumbprint", "key_file" }.Any(k => o[k] is { } mine && identity[k] is { } used && (string)mine! == (string)used!) ? null : o;
    }

    private static RenewalState Read(Home h, string slug, DateTimeOffset now, bool installed = false, string? problem = null)
    {
        var identity = Identity(h, slug); var renewal = Renewal(h, slug, identity);
        using var cert = X509Certificate2.CreateFromPem(File.ReadAllText(CertPath(h, slug, identity)));
        DateTimeOffset from = cert.NotBefore, until = cert.NotAfter;
        return new(from, until, now >= Authority.RenewableFrom(from, until), renewal == null ? null : KeyOfRequest(Path.Combine(Dir(h, slug), "renewal.csr.pem"), slug),
            renewal?["sent"] is JsonValue v && v.TryGetValue<bool>(out var sent) && sent, installed, problem, (string?)renewal?["told"] ?? "");
    }

    /// <summary>How long this department's certificate is good and whether a new one was asked for. Changes nothing. Null when there is no certificate yet.</summary>
    public static RenewalState? CertificateState(Home h, string name, DateTimeOffset now) => HasCertificate(h, name) ? Read(h, SlugOf(h, name), now) : null;

    /// <summary>
    /// Makes the new key and its request when the certificate is about to run out. The key it seals with now stays in use until the new certificate is here,
    /// and every file sealed with it stays good afterwards, because nothing is withdrawn.
    /// </summary>
    public static RenewalState Renew(Home h, string? nameOrSlug, DateTimeOffset now) => RenewAt(h, ResolveSlug(h, nameOrSlug), now);

    private static RenewalState RenewAt(Home h, string slug, DateTimeOffset now)
    {
        return InTurn(h, slug, () =>
        {
            var identity = Identity(h, slug); var name = (string)identity["name"]!;
            if (!File.Exists(CertPath(h, slug, identity))) throw new SealException($"'{name}' has no certificate yet, so there is nothing to renew.");
            var state = Read(h, slug, now);
            if (!state.Due) throw new SealException($"The certificate of '{name}' is good until {Time.Day(state.Until)}. It can be renewed from {Time.Day(Authority.RenewableFrom(state.From, state.Until))}.");
            if (state.Key != null) return state;
            var file = (string)identity["storage"]! == "file";
            MakeKey(Dir(h, slug), name, file, $"key-{Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant()}.pem", "renewal.csr.pem", "renewal.json", new JsonObject { ["created"] = Time.Iso(now) }, now);
            return Read(h, slug, now);
        });
    }

    /// <summary>The file a department sends when it has no company share.</summary>
    public static string RenewalRequest(Home h, string? nameOrSlug) => Path.Combine(Dir(h, ResolveSlug(h, nameOrSlug)), "renewal.csr.pem");

    /// <summary>
    /// The whole yearly renewal, looked at now and then by the seal box: make the new key in time, leave the request in the company share, and take the new
    /// certificate once the issuing department approved it. A share that does not answer is given up on and tried again at the next look.
    /// </summary>
    public static RenewalState KeepRenewed(Home h, string name, string? share, IReadOnlyCollection<string> pins, DateTimeOffset now)
    {
        var slug = SlugOf(h, name);
        // Nothing that goes wrong here may stop the sealing: the certificate in use is still good. A step that fails is said, and tried again at the next look.
        string? failed = null;
        try { ForgetFinished(h, slug); }
        catch (Exception e) when (e is not OutOfMemoryException) { failed = "The key that was replaced could not be removed from this computer yet: " + Display.Safe(e.Message); }
        var state = Read(h, slug, now, problem: failed);
        // A clock that is behind shows a certificate that has not begun. Nothing is asked for on a wrong date.
        if (!state.Due || now < state.From) return state;
        try { state = RenewAt(h, slug, now) with { Problem = failed }; }
        catch (Exception e) when (e is not OutOfMemoryException) { return state with { Problem = "A new key could not be made: " + Display.Safe(e.Message) }; }
        if (share == null) return state;
        var root = Path.GetFullPath(share); var dir = Dir(h, slug);
        var request = File.ReadAllBytes(Path.Combine(dir, "renewal.csr.pem"));
        string certFile = Path.Combine(root, "Certificates", Names.Slug(name) + ".pem"), requestFile = Path.Combine(root, "Requests", Names.Slug(name) + ".csr.pem");
        try
        {
            // The folder Trust is how the share is recognised. Without it, this path may be an empty place left behind by a share that is not connected.
            if (!Files.RunWithin(share, () => Directory.Exists(Path.Combine(root, "Trust")), out var there) || !there) return state with { Sent = false };
            if (!Files.RunWithin(share, () => (Cert: File.Exists(certFile) ? Files.ReadSmall(certFile) : null, Ca: File.Exists(certFile) ? Files.ReadSmallText(Path.Combine(root, "Trust", "ca.pem")) : null, Waiting: File.Exists(requestFile)), out var seen)) return state;
            // Until it is approved, the share still holds the certificate this department has. That is no problem, only "not yet".
            if (seen.Cert != null && MadeFor(seen.Cert, state.Key!))
            {
                using var authority = X509Certificate2.CreateFromPem(seen.Ca!);
                if (!pins.Contains(Crypto.Sha256Hex(authority))) return state with { Problem = "The authority in the share is not the one pinned for this department, so the new certificate was not installed." };
                InstallAt(h, slug, seen.Cert, authority, now);
                Files.RunWithin(share, () => { if (File.Exists(requestFile) && Files.ReadSmall(requestFile).AsSpan().SequenceEqual(request)) File.Delete(requestFile); return true; }, out _);
                return Read(h, slug, now, installed: true);
            }
            if (state.Sent && seen.Waiting) return state;
            if (!Files.RunWithin(share, () => { Directory.CreateDirectory(Path.GetDirectoryName(requestFile)!); Files.WriteAtomic(requestFile, request); return true; }, out _)) return state;
            Note(h, slug, "sent", JsonValue.Create(true));
            return state with { Sent = true };
        }
        catch (SealException e) { return state with { Problem = e.Message }; }
        catch (Exception e) when (e is not OutOfMemoryException)
        { return state with { Problem = "The company share could not be used for the new certificate: " + Display.Safe(e.Message) }; }
    }

    private static bool MadeFor(byte[] certFile, string key)
    {
        try { using var cert = ReadCert(certFile); return Crypto.GroupedFingerprint(Crypto.KeySha256Hex(cert.PublicKey)) == key; }
        catch (SealException) { return false; }
    }

    /// <summary>Remembers which reminder the person had.</summary>
    internal static void Told(Home h, string name, string what) => Note(h, SlugOf(h, name), "told", JsonValue.Create(what)!);

    private static void Note(Home h, string slug, string key, JsonNode value) => InTurn(h, slug, () =>
    {
        if (Renewal(h, slug, Identity(h, slug)) is not { } o) return false;
        o[key] = value;
        Files.SaveJson(Path.Combine(Dir(h, slug), "renewal.json"), o);
        return true;
    });

    /// <summary>Takes the key and the certificate that a renewal replaced off this computer. The files sealed with them carry what a check needs.</summary>
    private static void ForgetFinished(Home h, string slug)
    {
        if (Identity(h, slug)["finished"] == null) return;
        InTurn(h, slug, () =>
        {
            var identity = Identity(h, slug);
            if (!Clear(h, slug, identity)) return false;
            Files.SaveJson(Path.Combine(Dir(h, slug), "identity.json"), identity);
            return true;
        });
    }

    private static bool Clear(Home h, string slug, JsonObject identity)
    {
        if (identity["finished"] is not JsonObject old) return false;
        if ((string?)old["key_thumbprint"] is { } thumbprint) OsKeyStore.Remove(thumbprint);
        foreach (var at in new[] { "key_file", "cert_file" }) if ((string?)old[at] is { } file) File.Delete(Path.Combine(Dir(h, slug), file));
        identity.Remove("finished");
        return true;
    }

    /// <summary>Leaves this department's request in the company share for the issuing department to see. Nothing secret is in it.</summary>
    public static string PublishRequest(Home h, string name, string share)
    {
        var source = Path.Combine(Dir(h, SlugOf(h, name)), "request.csr.pem");
        if (!File.Exists(source)) throw new SealException($"There is no request for '{name}' on this computer.");
        var target = Path.Combine(Path.GetFullPath(share), "Requests", Names.Slug(name) + ".csr.pem");
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        Files.WriteAtomic(target, File.ReadAllBytes(source));
        return target;
    }

    /// <summary>
    /// If the issuing department has approved this department, takes the certificate from the share and installs it, but only when the authority on
    /// the share is one of the pinned ones and issued the certificate. Nothing is installed because a file merely turned up in a shared folder.
    /// Not approved yet is not a problem (Problem stays null); anything else that stops it is explained.
    /// </summary>
    public static (bool Installed, string? Problem) TryInstallFromShare(Home h, string name, string share, IReadOnlyCollection<string> pins, DateTimeOffset? now = null)
    {
        if (HasCertificate(h, name)) return (true, null);
        var root = Path.GetFullPath(share);
        var certFile = Path.Combine(root, "Certificates", Names.Slug(name) + ".pem");
        // A certificate that was approved before this program was updated waits under the older file name. Other names can share that one, so it counts only when it is for this key.
        if (!File.Exists(certFile))
        {
            if (Names.OlderSlug(name) is not { } older || !File.Exists(certFile = Path.Combine(root, "Certificates", older + ".pem"))) return (false, null);
            try { if (!MadeFor(Files.ReadSmall(certFile), RequestKeyFingerprint(h, name))) return (false, null); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return (false, null); }
        }
        if (pins.Count == 0)
            return (false, "No authority is pinned for this department, so the certificate in the share is not trusted. Run setup again with --pin-root.");
        try
        {
            using var authority = X509Certificate2.CreateFromPem(Files.ReadSmallText(Path.Combine(root, "Trust", "ca.pem")));
            if (!pins.Contains(Crypto.Sha256Hex(authority)))
                return (false, "The authority in the share is not the one pinned for this department, so nothing was installed.");
            InstallAt(h, SlugOf(h, name), Files.ReadSmall(certFile), authority, now ?? Time.Now());
            return (true, null);
        }
        catch (SealException e) { return (false, e.Message); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException or ArgumentException)
        { return (false, "The certificate or the authority in the share cannot be read safely: " + Display.Safe(e.Message)); }
    }

    public static SigningIdentity Load(Home h, string? nameOrSlug)
    {
        var slug = ResolveSlug(h, nameOrSlug);
        var identity = Identity(h, slug);
        var certPath = CertPath(h, slug, identity);
        if (!File.Exists(certPath))
            throw new SealException($"'{(string)identity["name"]!}' has no certificate yet. Send its request to the issuing department, then run 'department install'.");
        var cert = X509Certificate2.CreateFromPem(File.ReadAllText(certPath));
        if ((string)identity["storage"]! == "file")
        {
            var key = ECDsa.Create();
            key.ImportFromPem(File.ReadAllText(KeyPath(h, slug, identity)));
            return new KeyIdentity(cert, key);
        }
        return new OsKeyIdentity(cert, (string)identity["key_thumbprint"]!);
    }

    public static IEnumerable<string> List(Home h, DateTimeOffset now)
    {
        if (!Directory.Exists(h.Departments)) { yield return "No department is set up on this computer."; yield break; }
        foreach (var dir in Directory.GetDirectories(h.Departments).OrderBy(d => d, StringComparer.Ordinal))
        {
            var id = (JsonObject)JsonNode.Parse(File.ReadAllText(Path.Combine(dir, "identity.json")))!;
            var s = CertificateState(h, (string)id["name"]!, now);
            var state = s == null ? "WAITING FOR CERTIFICATE" : now > s.Until ? "RAN OUT" : s.Due ? "RUNS OUT SOON" : "READY";
            yield return $"{state,-24}{(string)id["name"]!}   key kept in {((string)id["storage"]! == "os" ? "the computer's store" : "a key file")}" +
                (s == null ? "" : $"   certificate good until {Time.Day(s.Until)}") + (s?.Key == null ? "" : $"   new key waiting for approval: {s.Key}");
        }
    }

    /// <summary>Takes the department off this computer: its key leaves the store and its folder is deleted.</summary>
    public static void Remove(Home h, string? nameOrSlug)
    {
        var slug = ResolveSlug(h, nameOrSlug);
        var identity = Identity(h, slug);
        // Every key this department has here: the one it seals with, one a renewal just replaced, and a new one that still waits for its certificate.
        foreach (var at in new[] { identity, identity["finished"] as JsonObject, Renewal(h, slug, identity) })
            if ((string?)at?["key_thumbprint"] is { } thumbprint) OsKeyStore.Remove(thumbprint);
        Directory.Delete(Dir(h, slug), true);
    }
}
