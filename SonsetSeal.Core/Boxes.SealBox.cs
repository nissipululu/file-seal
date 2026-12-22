using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using SonsetSeal.Content;

namespace SonsetSeal;

/// <summary>The department's seal box: files saved into "Drop here" are sealed on their own.</summary>
public static partial class Boxes
{
    // ------------------------------------------------------------------------------ the department's seal box

    public static string SetupSealBox(string folder, SealDefaults d)
    {
        var root = Path.GetFullPath(folder);
        // Folders only this user can open: nobody else on the computer can read what is sealed, or drop a file into the box.
        Files.MakeSecretDir(root);
        foreach (var sub in new[] { "Drop here", "Sealed", "Done", "Problems" }) Files.MakeSecretDir(Path.Combine(root, sub));
        var settings = new JsonObject { ["department"] = d.Department, ["made_by"] = d.MadeBy };
        foreach (var (key, value) in new[] { ("made_for", d.MadeFor), ("rights", d.Rights), ("contact", d.Contact), ("edits", d.Edits), ("reference", d.Reference), ("share", d.Share) })
            if (!string.IsNullOrWhiteSpace(value)) settings[key] = value;
        // Running setup again keeps the message setting and the pinned authority unless new ones are given: a re run must never forget who to trust.
        // Content records are made unless they were turned off, and running setup again keeps that choice.
        settings["records"] = d.Records ?? RecordsOn(ReadSettings(root));
        settings["notify"] = d.Notify != null ? CleanNotifyMode(d.Notify) : NotifyMode(root);
        var pins = (d.Pins ?? []).ToList();
        if (pins.Count == 0 && ReadSettings(root)?["pin_roots"] is JsonArray old) pins = old.Select(p => p!.GetValue<string>()).ToList();
        if (pins.Count > 0) settings["pin_roots"] = new JsonArray(TrustPolicy.NormalizePins(pins).Select(p => (JsonNode)JsonValue.Create(p)!).ToArray());
        Files.SaveJson(Path.Combine(root, "settings.json"), settings);
        ReadMe(root, "Seal box for " + d.Department + "\n\n" +
            "Save a file into the folder 'Drop here'. A few seconds later its sealed copy is in 'Sealed' and the original is in 'Done'.\n" +
            "To say who a file is for, put it in a folder named for them inside 'Drop here' (for example Drop here/Leasing team).\n" +
            "'What it is' is taken from the file's name. If something cannot be sealed it goes to 'Problems' with a note saying why.\n" +
            "Open status.txt to see what the box is doing. Nothing needs typing and there is no password.\n");
        return $"Set up a seal box in {root}. Save files into 'Drop here'.";
    }

    /// <summary>The box's settings file, or null when there is none or it cannot be read.</summary>
    private static JsonObject? ReadSettings(string root)
    {
        try
        {
            var path = Path.Combine(root, "settings.json");
            return File.Exists(path) ? JsonNode.Parse(File.ReadAllText(path)) as JsonObject : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Text.Json.JsonException) { return null; }
    }

    private static bool RecordsOn(JsonObject? settings) => settings?["records"] is not JsonValue v || !v.TryGetValue<bool>(out var on) || on;

    /// <summary>The authority fingerprints a box was set up to trust (empty when none).</summary>
    public static List<string> PinnedRoots(string folder) =>
        ReadSettings(Path.GetFullPath(folder))?["pin_roots"] is JsonArray pinned ? pinned.Select(p => p!.GetValue<string>()).ToList() : [];

    /// <summary>What the seal box was set up with, for a window that seals one file with the same details.</summary>
    internal static SealDefaults SealSettings(string folder) => LoadSealSettings(Path.GetFullPath(folder));

    private static SealDefaults LoadSealSettings(string root)
    {
        var path = Path.Combine(root, "settings.json");
        if (!File.Exists(path)) throw new SealException($"{root} is not a seal box yet. Run 'seal-box setup' first.");
        var o = (JsonObject)JsonNode.Parse(File.ReadAllText(path))!;
        var pins = o["pin_roots"] is JsonArray pinned ? pinned.Select(p => p!.GetValue<string>()).ToList() : [];
        return new SealDefaults(Get(o, "department") ?? throw new SealException("The seal box has no department."), Get(o, "made_by") ?? "", Get(o, "made_for"),
            Get(o, "rights"), Get(o, "contact"), Get(o, "edits"), Get(o, "reference"), Get(o, "share"), Pins: pins, Records: RecordsOn(o));
    }

    /// <summary>One pass over "Drop here". Returns how many were sealed, how many went to Problems, and how many are still waiting.</summary>
    public static BoxReport RunSealBoxOnce(Home home, string folder, DateTimeOffset now, TimeSpan? settle = null)
    {
        var root = Path.GetFullPath(folder);
        var defaults = LoadSealSettings(root);
        var drop = Path.Combine(root, "Drop here");
        Directory.CreateDirectory(drop);
        var notes = new List<BoxNote>();
        if (!Department.Exists(home, defaults.Department))
            throw new SealException($"This computer has no department called '{defaults.Department}'. Run 'setup' first.");
        if (!Department.HasCertificate(home, defaults.Department))
        {
            // Not approved yet. The certificate arrives through the company share, and is installed here the moment it shows up.
            var (installed, installProblem) = defaults.Share == null ? (false, null) : Department.TryInstallFromShare(home, defaults.Department, defaults.Share, defaults.Pins ?? [], now);
            if (!installed)
            {
                Status(root, installProblem ?? $"Waiting for the issuing department to approve {defaults.Department}. Files you save stay in 'Drop here' and are sealed as soon as it is approved.");
                if (installProblem != null && WarnOnce($"install|{root}|{installProblem}"))
                {
                    Log(root, $"CERTIFICATE NOT INSTALLED  {Display.Safe(installProblem)}");
                    notes.Add(new($"The certificate for {defaults.Department} was not installed. {Display.Safe(installProblem)}", true));
                }
                var waitingFiles = Files.Walk(drop).Count(f => !IsLitter(f));
                return new BoxReport(0, 0, waitingFiles, notes);
            }
            Log(root, "CERTIFICATE INSTALLED  the issuing department approved this department");
            notes.Add(new($"{defaults.Department} was approved by the issuing department and can seal files now", false));
        }
        var renewal = LookAfterCertificate(home, root, defaults, now, notes);
        if (!renewal.CanSeal(now))
            // Nothing is wrong with these files. They wait where they are, and are sealed as soon as the certificate is good again.
            return new BoxReport(0, 0, Files.Walk(drop).Count(f => !IsLitter(f)), notes);
        var identity = Department.Load(home, defaults.Department);
        int handled = 0, problems = 0, waiting = 0;
        TrustPolicy? shareTrust = null; var trustTried = false;
        foreach (var file in Files.Walk(drop).OrderBy(f => f, StringComparer.Ordinal).ToList())
        {
            var name = Path.GetFileName(file);
            if (IsLitter(file)) continue;
            // A half finished download must never be sealed, so a name that says so is taken at its word, but not for ever without a word about it.
            if (IsPartial(name))
            {
                if (StillChanging(file, now)) continue;
                waiting++;
                if (WarnOnce($"unfinished|{file}"))
                {
                    Log(root, $"NOT SEALED  {Display.Safe(Path.GetRelativePath(drop, file))}  its name says it is not finished");
                    notes.Add(new($"{Display.Safe(name)} was not sealed, because its name looks like a file that is not finished. Give it another name and it is sealed", true));
                }
                continue;
            }
            var readiness = Probe(file, now, settle ?? DefaultSettle);
            if (readiness == Readiness.Busy) { waiting++; continue; }
            var relativeDir = Path.GetRelativePath(drop, Path.GetDirectoryName(file)!);
            var madeFor = relativeDir == "." ? defaults.MadeFor : relativeDir.Split(Path.DirectorySeparatorChar)[0];
            string? failure = null;
            try
            {
                if (readiness != Readiness.Ready) throw new SealException(NotOpenedBecause(readiness));
                // A file that is already sealed and still genuine needs nothing: it goes on to Sealed as it is, with the seal it has.
                if (Checker.CarriesSeal(file) == true && defaults.Share != null && defaults.Pins is { Count: > 0 })
                {
                    if (!trustTried) { trustTried = true; shareTrust = ShareTrust(home, defaults, now); }
                    if (shareTrust != null && Checker.Check(file, shareTrust, now).Ok)
                    {
                        MoveTo(file, root, "Drop here", "Sealed");
                        Log(root, $"ALREADY SEALED   {Display.Safe(Path.GetRelativePath(drop, file))}");
                        notes.Add(new($"{Display.Safe(name)} was already sealed, so it was kept as it is", false));
                        handled++;
                        continue;
                    }
                }
                if (string.IsNullOrWhiteSpace(madeFor)) throw new SealException("I do not know who this file is for. Put it in a folder named for them inside 'Drop here', or give the box a default.");
                var fields = new Dictionary<string, string>
                {
                    ["Made by"] = defaults.MadeBy, ["Made for"] = madeFor, ["What it is"] = Path.GetFileNameWithoutExtension(name)
                };
                foreach (var (key, value) in new[] { ("Rights", defaults.Rights), ("Contact", defaults.Contact), ("Edits", defaults.Edits), ("Reference", defaults.Reference) })
                    if (!string.IsNullOrWhiteSpace(value)) fields[key] = value;
                var outDir = Path.Combine(root, "Sealed", relativeDir == "." ? "" : relativeDir);
                Directory.CreateDirectory(outDir);
                var outPath = UniquePath(Path.Combine(outDir, Path.GetFileName(Sealer.DefaultOut(file))));
                outPath = Sealer.Seal(file, identity, fields, outPath);
                MoveTo(file, root, "Drop here", "Done");
                Log(root, $"SEALED   {Display.Safe(Path.GetRelativePath(drop, file))}");
                notes.Add(new($"Sealed {Display.Safe(name)}{(outPath.EndsWith(name + ".sealed" + Carrier.Ending, StringComparison.Ordinal) ? " in a ZIP" : "")}", false));
                handled++;
                if (defaults.Records != false) Remember(home, root, outPath, identity, defaults.Share != null);
                if (defaults.Share != null)
                    try { SealNotes.Add(home, outPath, identity, now); }
                    catch (Exception e) when (e is not OutOfMemoryException) { Log(root, $"SEAL NOT NOTED   {Display.Safe(Path.GetFileName(outPath))}  {Display.Safe(e.Message)}"); }
                continue;
            }
            catch (SealException e) { failure = e.Message; }
            // A name too long for the Sealed folder, a full disk, a locked folder: one bad file goes to Problems like any other and never stops the box.
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { failure = "The sealed copy could not be written. " + e.Message; }

            try
            {
                Reject(file, root, "Drop here", "Problems", CouldNotSeal + failure);
                Log(root, $"PROBLEM  {Display.Safe(Path.GetRelativePath(drop, file))}  {Display.Safe(failure)}");
                notes.Add(new($"Could not seal {Display.Safe(name)}. {Display.Safe(failure)}", true));
                problems++;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                waiting++;
                if (WarnOnce($"stuck|{file}"))
                {
                    Log(root, $"STUCK  {Display.Safe(Path.GetRelativePath(drop, file))}  it could not be sealed or moved out of the way: {Display.Safe(e.Message)}");
                    notes.Add(new($"{Display.Safe(name)} could not be sealed and could not be moved out of the way. {Display.Safe(failure)}", true));
                }
            }
        }
        if (defaults.Share != null) { RecordStore.Send(home, defaults.Share, handled > 0 ? RecordStore.Often : RecordStore.Seldom); SealNotes.Send(home, defaults.Share, SealNotes.Every); }
        return new BoxReport(handled, problems, waiting, notes);
    }

    /// <summary>How often a box looks for its new certificate while it waits for one. Tests look every time.</summary>
    internal static TimeSpan RenewalEvery = TimeSpan.FromSeconds(30);
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, (Department.RenewalState State, long At)> Renewals = new();

    /// <summary>Has the certificate renewed in time, and says in the status line and in a few well spaced messages what the person has to do for it: one phone call.</summary>
    private static Department.RenewalState LookAfterCertificate(Home home, string root, SealDefaults d, DateTimeOffset now, List<BoxNote> notes)
    {
        var name = Display.Safe(d.Department);
        if (!Renewals.TryGetValue(root, out var last) || Stopwatch.GetElapsedTime(last.At) >= RenewalEvery || !last.State.CanSeal(now))
        {
            last = (Department.KeepRenewed(home, d.Department, d.Share, d.Pins ?? [], now), Stopwatch.GetTimestamp());
            Renewals[root] = last;
            if (last.State.Installed)
            {
                Log(root, $"CERTIFICATE RENEWED  good until {Time.Day(last.State.Until)}");
                notes.Add(new($"{name} has its new certificate, good until {Time.Day(last.State.Until)}", false));
            }
            if (last.State.Problem is { } problem && WarnOnce($"renew|{root}|{problem}"))
            {
                Log(root, $"CERTIFICATE NOT RENEWED YET  {Display.Safe(problem)}");
                notes.Add(new($"The certificate of {name} could not be renewed yet. {Display.Safe(problem)}", true));
            }
        }
        var s = last.State;
        var usual = $"Working. Save files into 'Drop here' and they are sealed within a few seconds. Department: {d.Department}.";
        if (now < s.From)
        {
            Status(root, $"This computer's clock says {Time.Day(now)}, but the certificate of {d.Department} only begins on {Time.Day(s.From)}. Set the clock right. Files you save stay in 'Drop here' until then.");
            if (WarnOnce($"clock|{root}")) notes.Add(new($"Nothing can be sealed: this computer's clock says {Time.Day(now)}. Set it right", true));
            return s;
        }
        var ended = now > s.Until;
        if (!s.Due) { Status(root, usual); return s; }
        if (s.Key == null)
        {
            Status(root, (ended ? $"The certificate of {d.Department} ran out on {Time.Day(s.Until)}, so nothing can be sealed. Files you save stay in 'Drop here'." : $"{usual} Its certificate runs out on {Time.Day(s.Until)}.") +
                $" A new key could not be made yet. This is tried again by itself, and log.txt says what is wrong.");
            return s;
        }
        var ask = $"Tell the issuing department this key, in person or by phone, so they can approve the new certificate: {s.Key}." +
            (d.Share == null ? " Send them the file renewal.csr.pem as well ('department renew' shows where it is)." : s.Sent ? "" : " The request could not be put in the company share yet. This is tried again by itself.");
        Status(root, ended ? $"The certificate of {d.Department} ran out on {Time.Day(s.Until)}, so nothing can be sealed. Files you save stay in 'Drop here' and are sealed as soon as the new certificate is approved. {ask}"
            : $"{usual} Its certificate runs out on {Time.Day(s.Until)}. {ask} Until then everything works as before.");
        // Three messages in all: when the new key is ready, in the last week, and when the certificate has ended.
        var stage = ended ? "ended" : s.Until - now <= TimeSpan.FromDays(7) ? "week" : "asked";
        if (s.Told != stage && (s.Sent || d.Share == null || ended))
        {
            try { Department.Told(home, d.Department, stage); }
            catch (Exception e) when (e is SealException or IOException or UnauthorizedAccessException) { /* the worst case is one message more after a restart */ }
            Renewals[root] = (s with { Told = stage }, last.At);
            Log(root, $"CERTIFICATE {(ended ? "RAN OUT" : "RUNS OUT")}  {Time.Day(s.Until)}  new key waiting for approval: {s.Key}");
            // The key comes first, so that no long department name can push it out of the message.
            notes.Add(new($"Tell the issuing department this key: {s.Key}. " + (ended ? $"{name} cannot seal, its certificate ran out on {Time.Day(s.Until)}"
                : $"The certificate of {name} runs out on {Time.Day(s.Until)}"), true, Alone: true));
        }
        return s;
    }

    /// <summary>The company's trust as the share shows it now, held to the pinned authority. Null when it cannot be used: the file is then treated as before.</summary>
    private static TrustPolicy? ShareTrust(Home home, SealDefaults d, DateTimeOffset now)
    {
        try { return Files.RunWithin(d.Share!, () => TrustPolicy.FromFolder(Path.Combine(d.Share!, "Trust"), now, d.Pins, home.SeenLists), out var trust) ? trust : null; }
        catch (Exception e) when (e is SealException or IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>Makes the content record of a file that was just sealed. The file is sealed whatever happens here.</summary>
    private static void Remember(Home home, string root, string sealedFile, SigningIdentity identity, bool send)
    {
        var name = Display.Safe(Path.GetFileName(sealedFile));
        try
        {
            if (ContentRecord.Make(sealedFile, identity, out var why) is { } record) RecordStore.Keep(home, record, send);
            else Log(root, $"NO CONTENT RECORD   {name}  {Display.Safe(why)}");
        }
        catch (Exception e) when (e is not OutOfMemoryException) { Log(root, $"NO CONTENT RECORD   {name}  {Display.Safe(e.Message)}"); }
    }
}
