// How the look of a picture is described: a 16 by 16 grid with a few signs and coarse levels for each square. Measured in the October 2026 survival study and frozen.
using System.Globalization;
using System.Numerics;
namespace SonsetSeal.Content;

internal sealed class Img { public int W, H; public byte[] Rgb = []; }

/// <summary>
/// The perceptual description of a picture, defined in NORMALISED coordinates: a G x G grid whatever the picture size or shape.
/// Per block: a few DCT coefficients of the block's detail (ternary or sign only), a coarse block mean (DC) and coarse chroma.
/// Nothing here is a picture: the finest thing stored per block is a handful of signs and a 3 to 6 bit mean.
/// </summary>
internal sealed class Design
{
    public int G = 32, T = 4, NCoef = 15, DcBits = 4, ChBits = 3, W = 4;
    public bool Ternary = true;
    public double Theta = 4;
    public bool NoFit;           // lab only: skip the global brightness and contrast fit
    public int N => G * T;                       // raster resolution this design reads
    public int Blocks => G * G;
    public int PatBits => Ternary ? NCoef * 2 : NCoef + 1;   // sign mode carries one extra "flat" flag
    public int BlockBits => PatBits + DcBits + 2 * ChBits;
    public int DataBytes => (BlockBits * Blocks + 7) / 8;
    public double DcStep => DcBits == 0 ? 256 : 256.0 / (1 << DcBits);
    public double ChStep => ChBits == 0 ? 256 : 128.0 / (1 << ChBits);
    public string Name => (NoFit ? "nofit-" : "") + $"g{G}{(Ternary ? "t" : "s")}{PatBits}-dc{DcBits}c{ChBits}-th{Theta.ToString("0.#", CultureInfo.InvariantCulture)}" + (T == 8 ? "-t8" : "");
    public Design Clone() => (Design)MemberwiseClone();
    public static Design Parse(string s)
    {
        // g32,t=4,k=15,m=t,th=4,dc=4,ch=3  (used inside the record)
        var d = new Design();
        foreach (var part in s.Split(',', StringSplitOptions.RemoveEmptyEntries))
        {
            var kv = part.Split('='); var v = kv[1];
            switch (kv[0]) { case "g": d.G = int.Parse(v); break; case "t": d.T = int.Parse(v); break; case "k": d.NCoef = int.Parse(v); break; case "m": d.Ternary = v == "t"; break; case "th": d.Theta = double.Parse(v, CultureInfo.InvariantCulture); break; case "dc": d.DcBits = int.Parse(v); break; case "ch": d.ChBits = int.Parse(v); break; case "w": d.W = int.Parse(v); break; case "nf": d.NoFit = v == "1"; break; }
        }
        return d;
    }
    public override string ToString() => $"g={G},t={T},k={NCoef},m={(Ternary ? "t" : "s")},th={Theta.ToString("0.###", CultureInfo.InvariantCulture)},dc={DcBits},ch={ChBits},w={W}" + (NoFit ? ",nf=1" : "");
}

/// <summary>The picture resampled (exact area average) to square rasters in normalised coordinates, 512 down to 32. Y, Cb, Cr.</summary>
internal sealed class Raster
{
    public int W, H;
    public readonly Dictionary<int, float[][]> Lv = [];
    public static readonly int[] Levels = [512, 256, 128, 64, 32];

    static float[] Half(float[] s, int n)
    {
        int m = n / 2; var o = new float[m * m];
        for (int y = 0; y < m; y++) for (int x = 0; x < m; x++) o[y * m + x] = 0.25f * (s[2 * y * n + 2 * x] + s[2 * y * n + 2 * x + 1] + s[(2 * y + 1) * n + 2 * x] + s[(2 * y + 1) * n + 2 * x + 1]);
        return o;
    }

    public static Raster Make(Img im)
    {
        var r = new Raster { W = im.W, H = im.H };
        int npx = im.W * im.H; var plane = new float[npx]; var p512 = new float[3][];
        for (int c = 0; c < 3; c++)
        {
            for (int i = 0; i < npx; i++)
            {
                float R = im.Rgb[i * 3], G = im.Rgb[i * 3 + 1], B = im.Rgb[i * 3 + 2];
                plane[i] = c == 0 ? 0.299f * R + 0.587f * G + 0.114f * B
                         : c == 1 ? 128f - 0.168736f * R - 0.331264f * G + 0.5f * B
                                  : 128f + 0.5f * R - 0.418688f * G - 0.081312f * B;
            }
            p512[c] = Hashing.Box(plane, im.W, im.H, 512, 512);
        }
        r.Lv[512] = p512;
        for (int li = 1; li < Levels.Length; li++) { int n = Levels[li - 1]; r.Lv[Levels[li]] = [Half(r.Lv[n][0], n), Half(r.Lv[n][1], n), Half(r.Lv[n][2], n)]; }
        return r;
    }

    /// <summary>Square raster of the picture rotated and flipped by t (bits 4 transpose, 1 flip x, 2 flip y), for the 8 turns search. Works because the raster is square in normalised coordinates.</summary>
    public Raster Turned(int t)
    {
        var o = new Raster { W = (t & 4) != 0 ? H : W, H = (t & 4) != 0 ? W : H };
        foreach (var (n, pl) in Lv) o.Lv[n] = pl.Select(p => Hashing.Transform(p, n, n, t).y).ToArray();
        return o;
    }
}

internal static class Zig
{
    static readonly Dictionary<int, (int u, int v)[]> Cache = [];
    /// <summary>AC positions of a t x t block in zigzag order (lowest frequencies first), without the DC.</summary>
    public static (int u, int v)[] Ac(int t)
    {
        lock (Cache)
        {
            if (Cache.TryGetValue(t, out var c)) return c;
            var l = new List<(int u, int v)>();
            for (int s = 0; s <= 2 * (t - 1); s++)
            {
                var diag = new List<(int u, int v)>();
                for (int u = 0; u < t; u++) { int v = s - u; if (v >= 0 && v < t) diag.Add((u, v)); }
                if (s % 2 == 0) diag.Reverse();
                l.AddRange(diag);
            }
            return Cache[t] = l.Skip(1).ToArray();
        }
    }
}

/// <summary>Raw (unquantised) measurements of a picture for one design.</summary>
internal sealed class Floats
{
    public Design D = null!;
    public float[] Mean = [], Cb = [], Cr = [], Coef = [];
}

/// <summary>Quantised descriptor: what the record stores.</summary>
internal sealed class Desc
{
    public Design D = null!;
    public sbyte[] Q = [];      // G*G*NCoef : ternary -1,0,1 or sign 0/1
    public byte[] Flat = [];    // sign mode only
    public byte[] Dc = [], Cb = [], Cr = [];
}

internal static class Dsc
{
    static readonly Dictionary<int, double[]> Mats = [];
    public static double[] Mat(int t)
    {
        lock (Mats)
        {
            if (Mats.TryGetValue(t, out var m)) return m;
            m = new double[t * t];
            for (int k = 0; k < t; k++) for (int n = 0; n < t; n++) m[k * t + n] = Math.Sqrt((k == 0 ? 1.0 : 2.0) / t) * Math.Cos(Math.PI * (2 * n + 1) * k / (2.0 * t));
            return Mats[t] = m;
        }
    }

    public static Floats Extract(Raster r, Design d)
    {
        int G = d.G, T = d.T, N = d.N, K = d.NCoef;
        var lv = r.Lv[N]; var ac = Zig.Ac(T).Take(K).ToArray(); var M = Mat(T);
        var f = new Floats { D = d, Mean = new float[G * G], Cb = new float[G * G], Cr = new float[G * G], Coef = new float[G * G * K] };
        var s = new double[T * T];
        for (int by = 0; by < G; by++) for (int bx = 0; bx < G; bx++)
        {
            int b = by * G + bx; double sm = 0, scb = 0, scr = 0;
            for (int y = 0; y < T; y++) for (int x = 0; x < T; x++)
            {
                int idx = (by * T + y) * N + bx * T + x; s[y * T + x] = lv[0][idx]; sm += lv[0][idx]; scb += lv[1][idx]; scr += lv[2][idx];
            }
            f.Mean[b] = (float)(sm / (T * T)); f.Cb[b] = (float)(scb / (T * T)); f.Cr[b] = (float)(scr / (T * T));
            for (int k = 0; k < K; k++)
            {
                var (u, v) = ac[k]; double c = 0;
                for (int y = 0; y < T; y++) { double mu = M[u * T + y]; for (int x = 0; x < T; x++) c += mu * M[v * T + x] * s[y * T + x]; }
                f.Coef[b * K + k] = (float)c;
            }
        }
        return f;
    }

    static byte QDc(double m, Design d) => d.DcBits == 0 ? (byte)0 : (byte)Math.Clamp((int)Math.Floor(m / d.DcStep), 0, (1 << d.DcBits) - 1);
    static byte QCh(double c, Design d) => d.ChBits == 0 ? (byte)0 : (byte)Math.Clamp((int)Math.Floor((c - 128) / d.ChStep) + (1 << (d.ChBits - 1)), 0, (1 << d.ChBits) - 1);
    public static double DeDc(int q, Design d) => (q + 0.5) * d.DcStep;
    public static double DeCh(int q, Design d) => 128 + (q - (1 << (d.ChBits - 1)) + 0.5) * d.ChStep;

    /// <summary>Quantise. For the record a = 1, b = 0 and no offsets. For a probe, a and b are the global brightness fit (probe = a * record + b) and cbOff, crOff the chroma offsets.</summary>
    public static Desc Quantise(Floats f, double a = 1, double b = 0, double cbOff = 0, double crOff = 0)
    {
        var d = f.D; int B = d.Blocks, K = d.NCoef;
        var o = new Desc { D = d, Q = new sbyte[B * K], Flat = new byte[B], Dc = new byte[B], Cb = new byte[B], Cr = new byte[B] };
        double inv = 1.0 / a;
        for (int i = 0; i < B; i++)
        {
            if (d.DcBits > 0) o.Dc[i] = QDc((f.Mean[i] - b) * inv, d);
            if (d.ChBits > 0) { o.Cb[i] = QCh(f.Cb[i] - cbOff, d); o.Cr[i] = QCh(f.Cr[i] - crOff, d); }
            if (d.Ternary)
                for (int k = 0; k < K; k++) { double c = f.Coef[i * K + k] * inv; o.Q[i * K + k] = (sbyte)(c > d.Theta ? 1 : c < -d.Theta ? -1 : 0); }
            else
            {
                double mx = 0; for (int k = 0; k < K; k++) mx = Math.Max(mx, Math.Abs(f.Coef[i * K + k] * inv));
                if (mx < d.Theta) o.Flat[i] = 1;
                else for (int k = 0; k < K; k++) o.Q[i * K + k] = (sbyte)(f.Coef[i * K + k] >= 0 ? 1 : 0);
            }
        }
        return o;
    }

    static double Median(List<double> v) { v.Sort(); int n = v.Count; return n == 0 ? 0 : n % 2 == 1 ? v[n / 2] : 0.5 * (v[n / 2 - 1] + v[n / 2]); }

    /// <summary>Global brightness and contrast fit of the probe's block means to the record's: probe = a * record + b, robust (outliers, such as an edit, are ignored).</summary>
    public static (double a, double b, double cbOff, double crOff) Fit(Desc rec, Floats p)
    {
        var d = rec.D; int B = d.Blocks; double a = 1, b = 0, cbo = 0, cro = 0;
        if (d.DcBits > 0)
        {
            var x = new double[B]; var y = new double[B];
            for (int i = 0; i < B; i++) { x[i] = DeDc(rec.Dc[i], d); y[i] = p.Mean[i]; }
            var diffs = new List<double>(B); for (int i = 0; i < B; i++) diffs.Add(y[i] - x[i]);
            b = Median(diffs); double thr = Math.Max(1.5 * d.DcStep, 8);
            for (int it = 0; it < 4; it++)
            {
                double sw = 0, sx = 0, sy = 0; int n = 0;
                for (int i = 0; i < B; i++) if (Math.Abs(y[i] - (a * x[i] + b)) < thr) { sw += 1; sx += x[i]; sy += y[i]; n++; }
                if (n < Math.Max(8, B * 3 / 10)) break;
                double mx = sx / sw, my = sy / sw, sxx = 0, sxy = 0;
                for (int i = 0; i < B; i++) if (Math.Abs(y[i] - (a * x[i] + b)) < thr) { sxx += (x[i] - mx) * (x[i] - mx); sxy += (x[i] - mx) * (y[i] - my); }
                if (sxx / sw < (2 * d.DcStep) * (2 * d.DcStep)) { a = 1; b = my - mx; }   // too little spread to know a contrast change: offset only
                else { a = Math.Clamp(sxy / sxx, 0.5, 2.0); b = my - a * mx; }
            }
        }
        if (d.ChBits > 0)
        {
            var e1 = new List<double>(B); var e2 = new List<double>(B);
            for (int i = 0; i < B; i++) { e1.Add(p.Cb[i] - DeCh(rec.Cb[i], d)); e2.Add(p.Cr[i] - DeCh(rec.Cr[i], d)); }
            cbo = Math.Clamp(Median(e1), -40, 40); cro = Math.Clamp(Median(e2), -40, 40);
        }
        return (a, b, cbo, cro);
    }

    static int Dz(int x) { x = Math.Abs(x); return x > 1 ? x - 1 : 0; }
    static bool AnyNz(sbyte[] q, int i, int k) { for (int j = 0; j < k; j++) if (q[i * k + j] != 0) return true; return false; }
    public static int Sc(byte s) => s & 127;
    public static bool Act(byte s) => (s & 128) != 0;

    /// <summary>How many marks of real detail a picture has. The first two signs of a square only say which way it slopes, and a smooth sky or a colour fade has nothing else.</summary>
    public static int Detail(Desc x) { int n = 0, K = x.D.NCoef; for (int i = 0; i < x.D.Blocks; i++) for (int k = 2; k < K; k++) if (x.Q[i * K + k] != 0) n++; return n; }

    /// <summary>Per block score of probe against record (0 = same). The probe is first fitted for global brightness, contrast and colour cast.</summary>
    public static byte[] Score(Desc rec, Floats probe, bool fit = true)
    {
        var d = rec.D; int B = d.Blocks, K = d.NCoef;
        var (a, b, cbo, cro) = fit && !d.NoFit ? Fit(rec, probe) : (1.0, 0.0, 0.0, 0.0);
        var p = Quantise(probe, a, b, cbo, cro); var s = new byte[B];
        for (int i = 0; i < B; i++)
        {
            int sc = 0;
            if (d.Ternary) for (int k = 0; k < K; k++) sc += Math.Abs(rec.Q[i * K + k] - p.Q[i * K + k]);
            else if (rec.Flat[i] == 1 && p.Flat[i] == 1) { }
            else if (rec.Flat[i] != p.Flat[i]) sc += K / 2 + 1;
            else for (int k = 0; k < K; k++) if (rec.Q[i * K + k] != p.Q[i * K + k]) sc++;
            if (d.DcBits > 0) sc += d.W * Dz(rec.Dc[i] - p.Dc[i]);
            if (d.ChBits > 0) sc += d.W * (Dz(rec.Cb[i] - p.Cb[i]) + Dz(rec.Cr[i] - p.Cr[i]));
            bool act = d.Ternary ? AnyNz(rec.Q, i, K) : rec.Flat[i] == 0;   // the RECORD has structure here (so a difference cannot make a region count as informative)
            s[i] = (byte)(Math.Min(sc, 127) | (act ? 128 : 0));
        }
        return s;
    }

    // ---- packing: one bit stream, block after block ----
    public static byte[] Pack(Desc x)
    {
        var d = x.D; var bits = new List<byte>(d.BlockBits * d.Blocks / 8 + 2); int cur = 0, n = 0;
        void Put(int v, int w) { for (int i = w - 1; i >= 0; i--) { cur = (cur << 1) | ((v >> i) & 1); if (++n == 8) { bits.Add((byte)cur); cur = 0; n = 0; } } }
        for (int i = 0; i < d.Blocks; i++)
        {
            if (d.Ternary) for (int k = 0; k < d.NCoef; k++) { int q = x.Q[i * d.NCoef + k]; Put(q == 0 ? 0 : q > 0 ? 1 : 2, 2); }
            else { Put(x.Flat[i], 1); for (int k = 0; k < d.NCoef; k++) Put(x.Q[i * d.NCoef + k], 1); }
            if (d.DcBits > 0) Put(x.Dc[i], d.DcBits);
            if (d.ChBits > 0) { Put(x.Cb[i], d.ChBits); Put(x.Cr[i], d.ChBits); }
        }
        if (n > 0) bits.Add((byte)(cur << (8 - n)));
        return bits.ToArray();
    }

    public static Desc Unpack(Design d, byte[] data)
    {
        if (data.Length != d.DataBytes) throw new InvalidDataException("The picture description has the wrong length.");
        var o = new Desc { D = d, Q = new sbyte[d.Blocks * d.NCoef], Flat = new byte[d.Blocks], Dc = new byte[d.Blocks], Cb = new byte[d.Blocks], Cr = new byte[d.Blocks] };
        int pos = 0;
        int Get(int w) { int v = 0; for (int i = 0; i < w; i++, pos++) v = (v << 1) | ((data[pos >> 3] >> (7 - (pos & 7))) & 1); return v; }
        for (int i = 0; i < d.Blocks; i++)
        {
            if (d.Ternary) for (int k = 0; k < d.NCoef; k++) { int v = Get(2); if (v == 3) throw new InvalidDataException("The picture description holds an impossible value."); o.Q[i * d.NCoef + k] = (sbyte)(v == 0 ? 0 : v == 1 ? 1 : -1); }
            else { o.Flat[i] = (byte)Get(1); for (int k = 0; k < d.NCoef; k++) o.Q[i * d.NCoef + k] = (sbyte)Get(1); }
            if (d.DcBits > 0) o.Dc[i] = (byte)Get(d.DcBits);
            if (d.ChBits > 0) { o.Cb[i] = (byte)Get(d.ChBits); o.Cr[i] = (byte)Get(d.ChBits); }
        }
        return o;
    }

    // ---- global fingerprints from the raster (PDQ style 256 bits from 64x64, pHash 64 bits from 32x32) ----
    static double[] DctK(float[] x, int n, int k)
    {
        var m = new double[k * n]; for (int i = 0; i < k; i++) for (int j = 0; j < n; j++) m[i * n + j] = Math.Sqrt(2.0 / n) * Math.Cos(Math.PI / (2.0 * n) * i * (2 * j + 1));
        var t = new double[k * n];
        for (int i = 0; i < k; i++) for (int c = 0; c < n; c++) { double s = 0; for (int r = 0; r < n; r++) s += m[i * n + r] * x[r * n + c]; t[i * n + c] = s; }
        var o = new double[k * k];
        for (int i = 0; i < k; i++) for (int j = 0; j < k; j++) { double s = 0; for (int c = 0; c < n; c++) s += t[i * n + c] * m[j * n + c]; o[i * k + j] = s; }
        return o;
    }
    static double Med(double[] v) { var s = (double[])v.Clone(); Array.Sort(s); int n = s.Length; return n % 2 == 1 ? s[n / 2] : (s[n / 2 - 1] + s[n / 2]) / 2; }

    public static (ulong[] pdq, ulong phash) Global(Raster r)
    {
        var c16 = DctK(r.Lv[64][0], 64, 16); double m16 = Med(c16); var q = new ulong[4];
        for (int i = 0; i < 256; i++) if (c16[i] > m16) q[i / 64] |= 1UL << (i % 64);
        var c8 = DctK(r.Lv[32][0], 32, 8); double m8 = Med(c8); ulong p = 0;
        for (int i = 0; i < 64; i++) if (c8[i] > m8) p |= 1UL << i;
        return (q, p);
    }
    public static int DistQ(ulong[] a, ulong[] b) => BitOperations.PopCount(a[0] ^ b[0]) + BitOperations.PopCount(a[1] ^ b[1]) + BitOperations.PopCount(a[2] ^ b[2]) + BitOperations.PopCount(a[3] ^ b[3]);
    public static string QHex(ulong[] q) => string.Concat(q.Select(v => v.ToString("x16")));
    public static ulong[] ParseQ(string hex) => Enumerable.Range(0, 4).Select(i => Convert.ToUInt64(hex.Substring(i * 16, 16), 16)).ToArray();

}

internal static class Hashing
{
    public static float[] Luma(Img im)
    {
        var y = new float[im.W * im.H];
        for (int i = 0; i < y.Length; i++) y[i] = 0.299f * im.Rgb[i * 3] + 0.587f * im.Rgb[i * 3 + 1] + 0.114f * im.Rgb[i * 3 + 2];
        return y;
    }

    static (int[] start, float[][] w) Plan(int src, int dst)
    {
        var st = new int[dst]; var ws = new float[dst][];
        double scale = (double)src / dst;
        for (int i = 0; i < dst; i++)
        {
            double a = i * scale, b = (i + 1) * scale;
            int i0 = Math.Min(src - 1, (int)Math.Floor(a)), i1 = Math.Min(src - 1, (int)Math.Ceiling(b) - 1); if (i1 < i0) i1 = i0;
            var w = new float[i1 - i0 + 1]; double tot = 0;
            for (int j = 0; j < w.Length; j++) { double wt = Math.Max(0, Math.Min(b, i0 + j + 1) - Math.Max(a, i0 + j)); w[j] = (float)wt; tot += wt; }
            if (tot <= 0) { w[0] = 1; tot = 1; }
            for (int j = 0; j < w.Length; j++) w[j] = (float)(w[j] / tot);
            st[i] = i0; ws[i] = w;
        }
        return (st, ws);
    }

    /// <summary>Exact area (box) average down to tw x th.</summary>
    public static float[] Box(float[] src, int w, int h, int tw, int th)
    {
        var (sx, wx) = Plan(w, tw); var (sy, wy) = Plan(h, th);
        var tmp = new float[tw * h];
        for (int y = 0; y < h; y++)
            for (int tx = 0; tx < tw; tx++)
            {
                float s = 0; var ww = wx[tx]; int b = y * w + sx[tx];
                for (int j = 0; j < ww.Length; j++) s += src[b + j] * ww[j];
                tmp[y * tw + tx] = s;
            }
        var dst = new float[tw * th];
        for (int ty = 0; ty < th; ty++)
            for (int tx = 0; tx < tw; tx++)
            {
                float s = 0; var ww = wy[ty];
                for (int j = 0; j < ww.Length; j++) s += tmp[(sy[ty] + j) * tw + tx] * ww[j];
                dst[ty * tw + tx] = s;
            }
        return dst;
    }

    /// <summary>The 8 flips and turns of a picture (the dihedral group): transpose, then flip x, then flip y, by bits of t.</summary>
    public static (float[] y, int w, int h) Transform(float[] y, int w, int h, int t)
    {
        if ((t & 4) != 0)
        {
            var z = new float[w * h];
            for (int yy = 0; yy < h; yy++) for (int xx = 0; xx < w; xx++) z[xx * h + yy] = y[yy * w + xx];
            y = z; (w, h) = (h, w);
        }
        if ((t & 1) != 0) { var z = new float[w * h]; for (int yy = 0; yy < h; yy++) for (int xx = 0; xx < w; xx++) z[yy * w + xx] = y[yy * w + (w - 1 - xx)]; y = z; }
        if ((t & 2) != 0) { var z = new float[w * h]; for (int yy = 0; yy < h; yy++) Array.Copy(y, (h - 1 - yy) * w, z, yy * w, w); y = z; }
        return (y, w, h);
    }
}
