using System.Diagnostics;
using System.Text.Json.Nodes;

namespace SonsetSeal;

/// <summary>
/// The authority helper, on the issuing department's computer. It keeps the company's list of withdrawn certificates from running out, and says when a
/// department has asked for its yearly certificate. It approves nobody and withdraws nobody: both stay with a person.
/// </summary>
public static partial class Boxes
{
    public const string AuthorityGroup = "authority";
    internal static readonly TimeSpan HelperEvery = TimeSpan.FromMinutes(1);
    /// <summary>A share that cannot be reached is normal for a while (a computer taken home). After this long a person is told, once a day.</summary>
    internal static readonly TimeSpan ShareQuietFor = TimeSpan.FromDays(2);
    /// <summary>How long a clock may look wrong before a person is told: a computer that has just been switched on sets its clock by itself.</summary>
    internal static TimeSpan ClockPatience = TimeSpan.FromMinutes(10);
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, long> FutureSince = new();

    /// <summary>The helper's own folder: its status, its log and its lock. Nothing secret is in it.</summary>
    public static string AuthorityHelperFolder(Home home) => Path.Combine(home.Root, "authority-helper");

    /// <summary>True when the helper starts at login on this computer.</summary>
    public static bool HasAuthorityHelper(Home home)
    {
        try { return File.Exists(LoginItemTarget(AuthorityGroup, AuthorityHelperFolder(home)).Path); }
        catch (SealException) { return false; }
    }

    /// <summary>One look: renew the list when it is due, put it in the share when the share does not have it, and see who needs a new certificate.</summary>
    public static BoxReport RunAuthorityHelperOnce(Home home, DateTimeOffset now)
    {
        var root = AuthorityHelperFolder(home);
        Files.MakeSecretDir(root);
        var notes = new List<BoxNote>();
        var started = FutureSince.TryGetValue(root, out var since);
        var list = Authority.KeepListFresh(home, now);
        if (!list.FromTheFuture) FutureSince.TryRemove(root, out _);
        else if (!started) FutureSince[root] = Stopwatch.GetTimestamp();
        else if (Stopwatch.GetElapsedTime(since) >= ClockPatience && WarnOnce($"helper-clock|{root}|{Time.Iso(now)[..10]}"))
        {
            Log(root, "LIST NOT RENEWED  it is dated later than this computer's clock");
            notes.Add(new($"The company's list was not renewed: this computer says it is {Time.Day(now)}, but the list is dated later. Set the date right. If the date is already right, run: sonsetseal authority publish", true));
        }

        var memoryPath = Path.Combine(root, "helper.json");
        var memory = ReadMemory(memoryPath); var before = memory.ToJsonString();
        if (list.Renewed) Log(root, $"LIST RENEWED  number {list.Number}, good until {Time.Day(list.Until)}");
        if (list.InShare != false) memory["share_ok"] = Time.Iso(now);
        else
        {
            if (WarnOnce($"helper-share|{root}|{list.Problem}")) Log(root, $"SHARE NOT UPDATED  {Display.Safe(list.Problem)}");
            var ok = Get(memory, "share_ok") is { } text ? Time.ParseIso(text) : now;
            memory["share_ok"] ??= Time.Iso(now);
            var days = (int)(now - ok).TotalDays;
            if (now - ok >= ShareQuietFor && Get(memory, "share_told") != Time.Iso(now)[..10])
            {
                memory["share_told"] = Time.Iso(now)[..10];
                notes.Add(new($"The company share could not be reached for {days} days. If this goes on, every check in the company stops. Connect this computer to the share", true));
            }
        }

        // Which seals exist by now. If a department's computer is lost later, this is what tells its earlier files from what a thief seals.
        if (!list.FromTheFuture)
        {
            var (added, ignored) = Authority.NoteSeals(home, now);
            if (added > 0) Log(root, $"SEALS NOTED  {added}");
            foreach (var name in ignored) Log(root, $"NOTE IGNORED  {Display.Safe(name)}  it was not signed by a department that can seal now");
        }

        // Who needs a new certificate. A department that asked is announced once; approving stays with a person, who checks the key by phone.
        var due = Authority.Renewable(home, now);
        var told = memory["renewals"] as JsonObject ?? [];
        foreach (var (c, asked) in due.Where(d => d.Asked && Get(told, d.Certificate.Serial) == null))
        {
            told[c.Serial] = Time.Iso(now);
            Log(root, $"RENEWAL ASKED  {Display.Safe(c.Name)}  its certificate runs out on {Time.Day(c.Until)}");
            notes.Add(new($"{Display.Safe(c.Name)} asks for its new certificate (the old one runs out on {Time.Day(c.Until)}). See it with: sonsetseal authority inbox", true));
        }
        foreach (var gone in told.Select(t => t.Key).Except(due.Select(d => d.Certificate.Serial)).ToList()) told.Remove(gone);
        if (memory["renewals"] == null) memory["renewals"] = told;
        if (memory.ToJsonString() != before) try { Files.SaveJson(memoryPath, memory); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* the worst case is one message more */ }

        Status(root, (list.FromTheFuture ? $"The list is NOT being renewed: this computer says it is {Time.Day(now)}, but the list is dated later. Set the date right. If the date is already right, run 'authority publish' once. " : "") +
            $"The list of withdrawn certificates is good until {Time.Day(list.Until)}." + (list.FromTheFuture ? "" : " It is signed again every day while this person is signed in on this computer.") +
            list.InShare switch
            {
                true => " The company share has the newest one.",
                false => " The company share does NOT have the newest one yet. This is tried again every minute, and log.txt says what is wrong.",
                null => $" No company share is set up, so copy {home.Trust} to every checking computer yourself before that day."
            } +
            string.Concat(due.Select(d => $"\n{Display.Safe(d.Certificate.Name)}: the certificate runs out on {Time.Day(d.Certificate.Until)}. " +
                (d.Asked ? "It asked for a new one. Approve it with 'authority inbox' and 'authority approve'." : "Its computer asks for a new one by itself the next time it is on."))));
        return new BoxReport(0, 0, 0, notes);
    }

    private static JsonObject ReadMemory(string path)
    {
        try { return File.Exists(path) ? JsonNode.Parse(File.ReadAllText(path)) as JsonObject ?? [] : []; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Text.Json.JsonException) { return []; }
    }
}
