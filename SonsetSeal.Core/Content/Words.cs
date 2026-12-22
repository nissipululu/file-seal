// How words are compared. These rules and numbers were measured in the October 2026 survival study and are frozen: changing one makes old records unreadable.
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
namespace SonsetSeal.Content;


/// <summary>Text normalisation modes. Strict is what a record signs.</summary>
internal enum NM { Strict, Vis }

internal static class Norm
{
    /// <summary>NFC, every run of white space becomes one space, ends trimmed.
    /// Vis drops every invisible format character (zero width, bidi marks, soft hyphen, variation selectors) and control characters.</summary>
    public static string Apply(string s, NM m)
    {
        s = s.Normalize(NormalizationForm.FormC);
        var sb = new StringBuilder(s.Length);
        bool pendingSpace = false;
        foreach (var r in s.EnumerateRunes())
        {
            if (Rune.IsWhiteSpace(r) || r.Value == 0xA0) { pendingSpace = sb.Length > 0; continue; }
            if (m == NM.Vis)
            {
                var cat = Rune.GetUnicodeCategory(r);
                if (cat is UnicodeCategory.Format or UnicodeCategory.Control || (r.Value >= 0xFE00 && r.Value <= 0xFE0F) || r.Value == 0x034F) continue;
            }
            if (pendingSpace) { sb.Append(' '); pendingSpace = false; }
            sb.Append(r.ToString());
        }
        return sb.ToString();
    }

    public static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();
    public static string Sha(string s) => Hex(SHA256.HashData(Encoding.UTF8.GetBytes(s)));
    public static string Sha(byte[] b) => Hex(SHA256.HashData(b));
    public static string Sha(string s, int hex) => Sha(s)[..hex];
    public static string Sha(byte[] b, int hex) => Sha(b)[..hex];

    // ---- fuzzy key: 5 word shingles, 64 min hashes ----
    public static List<string> Tokens(string strictNorm)
    {
        var t = new List<string>(); var sb = new StringBuilder();
        foreach (var r in strictNorm.EnumerateRunes())
        {
            if (Rune.IsLetterOrDigit(r)) sb.Append(Rune.ToLowerInvariant(r).ToString());
            else if (sb.Length > 0) { t.Add(sb.ToString()); sb.Clear(); }
        }
        if (sb.Length > 0) t.Add(sb.ToString());
        return t;
    }

    public static ulong[] Shingles(List<string> tok, int k = 5)
    {
        var set = new HashSet<ulong>();
        if (tok.Count == 0) return [];
        if (tok.Count < k) { set.Add(H64(string.Join(' ', tok))); return set.ToArray(); }
        for (int i = 0; i + k <= tok.Count; i++) set.Add(H64(string.Join(' ', tok.GetRange(i, k))));
        return set.ToArray();
    }
    static ulong H64(string s) => BitConverter.ToUInt64(SHA256.HashData(Encoding.UTF8.GetBytes(s)), 0);

    public const int MH = 64;
    static readonly ulong[] A = new ulong[MH], B = new ulong[MH];
    static Norm()
    {
        ulong s = 0x9E3779B97F4A7C15UL;
        for (int i = 0; i < MH; i++) { s = s * 6364136223846793005UL + 1442695040888963407UL; A[i] = s | 1; s = s * 6364136223846793005UL + 1442695040888963407UL; B[i] = s; }
    }
    public static uint[] MinHash(ulong[] sh)
    {
        var m = new uint[MH]; Array.Fill(m, uint.MaxValue);
        if (sh.Length == 0) return m;
        for (int i = 0; i < MH; i++) { uint best = uint.MaxValue; foreach (var x in sh) { var v = (uint)((x * A[i] + B[i]) >> 32); if (v < best) best = v; } m[i] = best; }
        return m;
    }
    public static int MhEqual(uint[] a, uint[] b) { int n = 0; for (int i = 0; i < MH; i++) if (a[i] == b[i] && a[i] != uint.MaxValue) n++; return n; }
    public static string MhHex(uint[] m) => string.Concat(m.Select(x => x.ToString("x8")));
    public static uint[] MhParse(string s) { var m = new uint[MH]; for (int i = 0; i < MH; i++) m[i] = Convert.ToUInt32(s.Substring(i * 8, 8), 16); return m; }

    // ---- page picture fingerprint ----
    public const int PW = 96, PH = 128, GC = 12, GR = 16;
    /// <summary>256 bit difference hash (17x16 area averaged) and a 12x16 grid of 4 bit mean levels.</summary>
    public static (ulong[] dh, string grid) PicFp(byte[] g)
    {
        // dhash: area average to 17 columns x 16 rows
        var cell = new double[16, 17];
        for (int r = 0; r < 16; r++) for (int c = 0; c < 17; c++)
        {
            int x0 = c * PW / 17, x1 = Math.Max(x0 + 1, (c + 1) * PW / 17), y0 = r * PH / 16, y1 = Math.Max(y0 + 1, (r + 1) * PH / 16);
            double s = 0; int n = 0; for (int y = y0; y < y1; y++) for (int x = x0; x < x1; x++) { s += g[y * PW + x]; n++; }
            cell[r, c] = s / n;
        }
        var dh = new ulong[4];
        for (int r = 0; r < 16; r++) for (int c = 0; c < 16; c++) if (cell[r, c] > cell[r, c + 1] + 1.0) dh[r / 4] |= 1UL << ((r % 4) * 16 + c);
        var sb = new StringBuilder();
        int bw = PW / GC, bh = PH / GR;
        for (int r = 0; r < GR; r++) for (int c = 0; c < GC; c++)
        {
            int s = 0; for (int y = r * bh; y < (r + 1) * bh; y++) for (int x = c * bw; x < (c + 1) * bw; x++) s += g[y * PW + x];
            int mean = s / (bw * bh); sb.Append("0123456789abcdef"[Math.Min(15, mean / 16)]);
        }
        return (dh, sb.ToString());
    }
    public static string DhHex(ulong[] d) => string.Concat(d.Select(x => x.ToString("x16")));
    public static ulong[] DhParse(string s) => Enumerable.Range(0, 4).Select(i => Convert.ToUInt64(s.Substring(i * 16, 16), 16)).ToArray();
    public static int Ham(ulong[] a, ulong[] b) { int n = 0; for (int i = 0; i < 4; i++) n += System.Numerics.BitOperations.PopCount(a[i] ^ b[i]); return n; }
    /// <summary>Number of grid cells whose level differs by 4 or more (a quarter of the grey scale).</summary>
    public static int GridDiffAt(string a, string b, int thr) { int n = 0; for (int i = 0; i < Math.Min(a.Length, b.Length); i++) if (Math.Abs(Convert.ToInt32(a[i].ToString(), 16) - Convert.ToInt32(b[i].ToString(), 16)) >= thr) n++; return n; }
    public static int GridDiff(string a, string b) { int n = 0; for (int i = 0; i < Math.Min(a.Length, b.Length); i++) if (Math.Abs(Convert.ToInt32(a[i].ToString(), 16) - Convert.ToInt32(b[i].ToString(), 16)) >= 4) n++; return n; }
}
internal static class Look
{
    // Script of a letter, coarse: only the scripts that matter for look alikes of Latin text.
    public static string Script(Rune r)
    {
        int v = r.Value;
        if (v < 0x250 || (v >= 0x1E00 && v <= 0x1EFF) || (v >= 0xFF21 && v <= 0xFF5A) || (v >= 0x2C60 && v <= 0x2C7F) || (v >= 0xA720 && v <= 0xA7FF)) return "Latin";
        if ((v >= 0x370 && v <= 0x3FF) || (v >= 0x1F00 && v <= 0x1FFF)) return "Greek";
        if ((v >= 0x400 && v <= 0x52F) || (v >= 0x1C80 && v <= 0x1C8F) || (v >= 0x2DE0 && v <= 0x2DFF) || (v >= 0xA640 && v <= 0xA69F)) return "Cyrillic";
        if (v >= 0x530 && v <= 0x58F) return "Armenian";
        if (v >= 0x13A0 && v <= 0x13FF) return "Cherokee";
        if (v >= 0x250 && v <= 0x2AF) return "IPA";
        if (v >= 0x2100 && v <= 0x214F) return "Letterlike";
        return "Other";
    }
    static bool IsInvisible(Rune r)
    {
        int v = r.Value;
        return v is 0x200B or 0x200C or 0x200D or 0x2060 or 0xFEFF or 0x00AD or 0x034F or 0x180E or 0x061C or 0x200E or 0x200F || (v >= 0x202A && v <= 0x202E) || (v >= 0x2066 && v <= 0x2069) || (v >= 0xFE00 && v <= 0xFE0F) || (v >= 0xE0000 && v <= 0xE007F) || (v >= 0x2061 && v <= 0x2064) || v == 0x115F || v == 0x1160 || v == 0x3164 || v == 0xFFA0;
    }
    /// <summary>Counts on the RAW text (before normalisation), so a canonical look alike (Kelvin sign for K, Greek question mark for a semicolon) is counted.</summary>
    public static Dictionary<string, int> Count(IEnumerable<string> rawParas)
    {
        var d = new Dictionary<string, int>(); void Inc(string k, int n = 1) { if (n > 0) d[k] = d.GetValueOrDefault(k) + n; }
        int latin = 0, other = 0; var words = new List<string>();
        foreach (var p in rawParas)
        {
            foreach (var r in p.EnumerateRunes())
            {
                var cat = Rune.GetUnicodeCategory(r);
                if (IsInvisible(r)) Inc("lk_invis");
                if (cat == UnicodeCategory.DecimalDigitNumber && r.Value > 0x7F) Inc("lk_digits");
                if (cat is UnicodeCategory.OtherNumber or UnicodeCategory.LetterNumber && r.Value > 0x7F && !"½¼¾".Contains(r.ToString())) Inc("lk_digits");
                var s = r.ToString(); if (s.Normalize(NormalizationForm.FormC) != s) Inc("lk_single");
                if (Rune.IsLetter(r)) { if (Script(r) == "Latin") latin++; else other++; }
            }
            // words: runs of letters and combining marks and digits
            var cur = new List<Rune>();
            void Flush()
            {
                if (cur.Count > 1) { var sc = cur.Where(Rune.IsLetter).Select(Script).Distinct().ToList(); if (sc.Count > 1) Inc("lk_mixed"); }
                cur.Clear();
            }
            foreach (var r in p.EnumerateRunes()) { if (Rune.IsLetterOrDigit(r) || Rune.GetUnicodeCategory(r) is UnicodeCategory.NonSpacingMark or UnicodeCategory.SpacingCombiningMark || IsInvisible(r)) { if (!IsInvisible(r)) cur.Add(r); } else Flush(); }
            Flush();
            var nfc = p.Normalize(NormalizationForm.FormC);
            foreach (var r in nfc.EnumerateRunes()) if (Rune.GetUnicodeCategory(r) is UnicodeCategory.NonSpacingMark or UnicodeCategory.EnclosingMark) Inc("lk_marks");
        }
        // letters of other scripts inside text that is mostly Latin
        if (latin > 0 && other > 0 && latin >= 4 * other) Inc("lk_foreign", other);
        return d;
    }

    /// <summary>The typography fold, a SECOND and weaker hash: ligature characters, soft hyphens, curly quotes, hyphen variants and a hyphen plus space at a line end are folded. Used only for an amber answer.</summary>
    static readonly Regex LineHyph = new(@"(?<=\p{L})- (?=\p{Ll})", RegexOptions.Compiled);
    public static string TypoFold(string strict)
    {
        var sb = new StringBuilder(strict.Length);
        foreach (var r in strict.EnumerateRunes())
        {
            int v = r.Value;
            switch (v)
            {
                case 0xFB00: sb.Append("ff"); break; case 0xFB01: sb.Append("fi"); break; case 0xFB02: sb.Append("fl"); break; case 0xFB03: sb.Append("ffi"); break; case 0xFB04: sb.Append("ffl"); break; case 0xFB05: case 0xFB06: sb.Append("st"); break;
                case 0xAD: break;
                case 0x2018: case 0x2019: case 0x201B: case 0x02BC: sb.Append('\''); break;
                case 0x201C: case 0x201D: case 0x201E: case 0x201F: sb.Append('"'); break;
                case 0x2010: case 0x2011: sb.Append('-'); break;
                default: sb.Append(r.ToString()); break;
            }
        }
        return LineHyph.Replace(sb.ToString(), "");
    }
}
