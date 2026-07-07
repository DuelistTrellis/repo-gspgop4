using System;
using System.IO;
using System.IO.Compression;
using dnlib.DotNet;

class P {
    static void Main(string[] a) {
        var exe = a[0]; var outDir = a[1];
        Directory.CreateDirectory(outDir);
        var mod = ModuleDefMD.Load(exe);
        foreach (var r in mod.Resources) {
            if (!(r is EmbeddedResource er)) continue;
            var name = er.Name.String;
            if (!name.StartsWith("costura.", StringComparison.OrdinalIgnoreCase)) continue;
            bool compressed = name.EndsWith(".compressed", StringComparison.OrdinalIgnoreCase);
            var inner = name.Substring("costura.".Length);
            if (compressed) inner = inner.Substring(0, inner.Length - ".compressed".Length);
            var data = er.CreateReader().ToArray();
            byte[] outBytes;
            if (compressed) {
                using var ms = new MemoryStream(data);
                using var ds = new DeflateStream(ms, CompressionMode.Decompress);
                using var os = new MemoryStream();
                ds.CopyTo(os);
                outBytes = os.ToArray();
            } else outBytes = data;
            var path = Path.Combine(outDir, inner);
            File.WriteAllBytes(path, outBytes);
            Console.WriteLine($"{name} -> {inner} ({outBytes.Length} bytes)");
        }
    }
}
