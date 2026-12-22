using System.Buffers.Binary;
using System.Text;
using System.Text.RegularExpressions;

namespace SonsetSeal;

/// <summary>
/// Some files can hold a seal after their own last byte and open exactly as before: PDF, pictures, Word. Others are harmed by it: a text file shows the seal
/// as rubbish at its end, a table gets extra rows, a web page or a disk image may not open. Those travel in an ordinary ZIP that holds the untouched
/// file, and the ZIP carries the seal, in the comment every ZIP may have at its end. Any program that opens a ZIP gives the file back byte for byte.
/// </summary>
internal static class Carrier
{
    public const string Ending = ".zip";
    /// <summary>A ZIP's comment can be this long, and the seal has to fit in it.</summary>
    public const int MaxComment = 65535;
    /// <summary>Beyond this a ZIP needs a newer form that not every program opens.</summary>
    public const long MaxInner = uint.MaxValue - 100_000L;
    private const ushort Version = 20, Utf8Name = 0x0800, Stored = 0, MadeOnUnix = 3 << 8;
    private const int LocalSize = 30, CentralSize = 46, EndSize = 22;

    /// <summary>The first bytes of the kinds that were tried with a seal after their end and opened unchanged. A kind that is not here is carried, so nothing is harmed by a guess.</summary>
    public static bool HoldsSeal(ReadOnlySpan<byte> head)
    {
        if (head.StartsWith("%PDF"u8) || head.StartsWith("{\\rtf"u8)) return true;
        if (head.Length < 16) return false;
        // Names of kinds made of plain letters can also begin an ordinary text. The real ones have bytes near them that no text has.
        var notText = head[..16].ContainsAnyInRange((byte)0, (byte)8) || head[..16].ContainsAnyInRange((byte)14, (byte)31);
        return head.StartsWith("PK\u0003\u0004"u8)
            || head.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xD8, 0xFF]) || head.StartsWith((ReadOnlySpan<byte>)[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
            || head.StartsWith("II*\0"u8) || head.StartsWith("MM\0*"u8) || head.StartsWith("\0\0\0\u000CjP  "u8)
            || head[0] == 0 && head[4..8].SequenceEqual("ftyp"u8)
            || notText && (head.StartsWith("GIF87a"u8) || head.StartsWith("GIF89a"u8) || head.StartsWith("BM"u8) || head.StartsWith("8BPS"u8)
                || head.StartsWith("RIFF"u8) && (head[8..12].SequenceEqual("WAVE"u8) || head[8..12].SequenceEqual("WEBP"u8))
                || head.StartsWith("FORM"u8) && (head[8..12].SequenceEqual("AIFF"u8) || head[8..12].SequenceEqual("AIFC"u8)));
    }

    public static bool HoldsSeal(Stream file, long from, long length)
    {
        file.Seek(from, SeekOrigin.Begin);
        var head = new byte[Math.Min(16, length)];
        return file.ReadAtLeast(head, head.Length, throwOnEndOfStream: false) == head.Length && HoldsSeal(head);
    }

    /// <summary>The file's name as it stands in the ZIP: safe to unpack on a Mac and on Windows, whatever it was called here.</summary>
    internal static string SafeName(string name)
    {
        var safe = new StringBuilder();
        foreach (var rune in NameLetters.Join(name).EnumerateRunes())
            safe.Append(rune.Value < 32 || "<>:\"/\\|?*".Contains((char)Math.Min(rune.Value, 0xFFFF)) || Display.Safe(rune.ToString()) != rune.ToString() ? "_" : rune.ToString());
        var clean = safe.ToString().TrimEnd('.', ' ');
        if (clean.Length == 0) clean = "file";
        return Regex.IsMatch(clean, "^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\\.|\\z)", RegexOptions.IgnoreCase) ? "_" + clean : clean;
    }

    /// <summary>
    /// Writes the whole ZIP except its comment, whose length has to be known now, and leaves the stream at its end. The bytes are read from the input once.
    /// </summary>
    public static void Write(Stream input, long from, long length, string name, DateTime written, bool program, int comment, Stream o)
    {
        if (length > MaxInner) throw new SealException("This kind of file cannot carry a seal itself, and it is too large (over 4 GB) for the ZIP it would travel in. Put it in a ZIP of your own and seal that.");
        var called = Encoding.UTF8.GetBytes(name);
        written = written.Year < 1980 ? new DateTime(1980, 1, 1) : written.Year > 2107 ? new DateTime(2107, 12, 31) : written;
        var time = (ushort)(written.Hour << 11 | written.Minute << 5 | written.Second / 2); var date = (ushort)(written.Year - 1980 << 9 | written.Month << 5 | written.Day);
        var start = new byte[LocalSize + called.Length]; var head = start.AsSpan();
        "PK\u0003\u0004"u8.CopyTo(head); Short(head, 4, Version); Short(head, 6, Utf8Name); Short(head, 8, Stored); Short(head, 10, time); Short(head, 12, date);
        Long(head, 18, (uint)length); Long(head, 22, (uint)length); Short(head, 26, (ushort)called.Length); called.CopyTo(head[LocalSize..]);
        o.Write(start);
        var crc = new Crc32(); var buffer = new byte[1 << 20];
        input.Seek(from, SeekOrigin.Begin);
        for (var remaining = length; remaining > 0;)
        {
            var read = input.Read(buffer, 0, (int)Math.Min(buffer.Length, remaining));
            if (read == 0) throw new SealException("The file changed while I was sealing it.");
            crc.Append(buffer.AsSpan(0, read)); o.Write(buffer, 0, read); remaining -= read;
        }
        var sum = crc.GetCurrentHashAsUInt32();
        var end = new byte[CentralSize + called.Length + EndSize]; var c = end.AsSpan();
        "PK\u0001\u0002"u8.CopyTo(c); Short(c, 4, MadeOnUnix | Version); Short(c, 6, Version); start.AsSpan(6, 8).CopyTo(c[8..]); Long(c, 16, sum); start.AsSpan(18, 10).CopyTo(c[20..]);
        Long(c, 38, (program ? 0x81EDu : 0x81A4u) << 16);   // an ordinary file its owner can write and everybody can read, and run if it was a program
        called.CopyTo(c[CentralSize..]);
        var e = c[(CentralSize + called.Length)..];
        "PK\u0005\u0006"u8.CopyTo(e); Short(e, 8, 1); Short(e, 10, 1); Long(e, 12, (uint)(CentralSize + called.Length)); Long(e, 16, (uint)(start.Length + length)); Short(e, 20, (ushort)comment);
        o.Write(end);
        o.Seek(14, SeekOrigin.Begin); Long(start, 14, sum); o.Write(start, 14, 4); o.Seek(0, SeekOrigin.End);
    }

    public sealed record Inner(string Name, long From, long Length);

    /// <summary>The file inside, when these bytes are exactly such a ZIP as this program writes. Anything else, however similar, gives null and is treated as what it is.</summary>
    public static Inner? Open(Stream file, long length)
    {
        if (length < LocalSize + CentralSize + EndSize + 2) return null;
        var start = new byte[LocalSize]; file.Seek(0, SeekOrigin.Begin); file.ReadExactly(start);
        if (!start.AsSpan().StartsWith("PK\u0003\u0004"u8) || Short(start, 4) != Version || Short(start, 6) != Utf8Name || Short(start, 8) != Stored || Short(start, 28) != 0) return null;
        int called = Short(start, 26); long size = Long(start, 22);
        if (called == 0 || Long(start, 18) != size || length != LocalSize + called + size + CentralSize + called + EndSize) return null;
        var name = new byte[called]; file.ReadExactly(name);
        var end = new byte[CentralSize + called + EndSize]; file.Seek(LocalSize + called + size, SeekOrigin.Begin); file.ReadExactly(end);
        var c = end.AsSpan(); var e = c[(CentralSize + called)..];
        if (!c.StartsWith("PK\u0001\u0002"u8) || Short(c, 4) != (MadeOnUnix | Version) || !c.Slice(6, 26).SequenceEqual(start.AsSpan(4, 26)) || !c.Slice(CentralSize, called).SequenceEqual(name) || !c.Slice(32, 6).SequenceEqual(new byte[6]) || Long(c, 42) != 0
            || !e.StartsWith("PK\u0005\u0006"u8) || Long(e, 4) != 0 || Short(e, 8) != 1 || Short(e, 10) != 1 || Long(e, 12) != CentralSize + called || Long(e, 16) != LocalSize + called + size) return null;
        string text;
        try { text = new UTF8Encoding(false, true).GetString(name); } catch (DecoderFallbackException) { return null; }
        return SafeName(text) == text ? new Inner(text, LocalSize + called, size) : null;
    }

    private static void Short(Span<byte> b, int at, int v) => BinaryPrimitives.WriteUInt16LittleEndian(b[at..], (ushort)v);
    private static void Long(Span<byte> b, int at, uint v) => BinaryPrimitives.WriteUInt32LittleEndian(b[at..], v);
    private static ushort Short(ReadOnlySpan<byte> b, int at) => BinaryPrimitives.ReadUInt16LittleEndian(b[at..]);
    private static uint Long(ReadOnlySpan<byte> b, int at) => BinaryPrimitives.ReadUInt32LittleEndian(b[at..]);
}

/// <summary>The checksum a ZIP asks for. It guards against accidents in unpacking and has nothing to do with the seal.</summary>
internal sealed class Crc32
{
    private static readonly uint[] Table = Enumerable.Range(0, 256).Select(i => { var c = (uint)i; for (var k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320 ^ c >> 1 : c >> 1; return c; }).ToArray();
    private uint _sum = 0xFFFFFFFF;
    public void Append(ReadOnlySpan<byte> bytes) { var s = _sum; foreach (var b in bytes) s = Table[(s ^ b) & 0xFF] ^ s >> 8; _sum = s; }
    public uint GetCurrentHashAsUInt32() => ~_sum;
}
