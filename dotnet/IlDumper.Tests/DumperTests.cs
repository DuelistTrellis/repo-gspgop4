using System.Diagnostics;
using MeruDevTools.IlDumper;
using Xunit;

namespace MeruDevTools.IlDumper.Tests;

public class DumperTests
{
    [Fact]
    public void SafeName_is_filesystem_safe_and_disambiguated()
    {
        string s = Dumper.SafeName("Foo/Bar.dll", 0x140000000);
        Assert.DoesNotContain('/', s);
        Assert.DoesNotContain(".dll", s);
        Assert.EndsWith("_140000000", s);
        Assert.StartsWith("Bar", s);
    }

    [Fact]
    public void SafeName_handles_null_and_empty()
    {
        Assert.StartsWith("module", Dumper.SafeName(null, 0x1000));
        Assert.StartsWith("module", Dumper.SafeName("", 0x1000));
    }

    [Fact]
    public void Snapshot_of_self_captures_modules_and_reconstructs_il()
    {
        // ClrMD can snapshot the current process (PSS); the test host has many
        // file-backed managed modules whose in-memory images we can read and
        // reconstruct — this exercises the full ClrMD → AsmResolver pipeline the
        // NecroBit workflow relies on, without needing a protected target here.
        int pid = Process.GetCurrentProcess().Id;
        string outDir = Path.Combine(Path.GetTempPath(), "meru-ildumper-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            DumpResult result = Dumper.Snapshot(pid, outDir);

            Assert.True(result.Modules.Count > 0, "expected at least one managed module");
            Assert.True(File.Exists(Path.Combine(outDir, "manifest.json")), "manifest not written");
            // At least one module should reconstruct into a loadable assembly with IL.
            Assert.True(result.ReconstructedCount > 0, "no module reconstructed by AsmResolver");
            Assert.True(result.TotalMethodsWithIl > 0, "no IL method bodies recovered");
            // The reconstructed file for a reconstructed module must exist on disk.
            var recon = result.Modules.First(m => m.Reconstructed != null);
            Assert.True(File.Exists(Path.Combine(outDir, recon.Reconstructed!)), "reconstructed dll missing");
            Assert.NotNull(recon.RawImage);
            Assert.True(File.Exists(Path.Combine(outDir, recon.RawImage!)), "raw image missing");
        }
        finally
        {
            try { Directory.Delete(outDir, recursive: true); } catch { /* best effort */ }
        }
    }
}
