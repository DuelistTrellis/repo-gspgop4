using System.Text.Json;
using System.Text.Json.Serialization;
using AsmResolver.DotNet;
using AsmResolver.IO;
using AsmResolver.PE.File;
using Microsoft.Diagnostics.Runtime;

namespace MeruDevTools.IlDumper;

/// One dumped managed module.
public sealed class ModuleEntry
{
    public string Name { get; set; } = "";
    public string Assembly { get; set; } = "";
    public ulong ImageBase { get; set; }
    public ulong Size { get; set; }
    public bool IsDynamic { get; set; }
    /// path (relative to the out dir) of the raw in-memory image we captured.
    public string? RawImage { get; set; }
    /// path of the AsmResolver-reconstructed, loadable assembly (when parse succeeded).
    public string? Reconstructed { get; set; }
    /// number of methods carrying a CIL body in the reconstructed module.
    public int MethodsWithIl { get; set; }
    public string? Note { get; set; }
}

/// The result of a dump run (also written to `manifest.json`).
public sealed class DumpResult
{
    public int Pid { get; set; }
    public string Runtime { get; set; } = "";
    public string OutDir { get; set; } = "";
    public List<ModuleEntry> Modules { get; set; } = new();

    public int ReconstructedCount => Modules.Count(m => m.Reconstructed != null);
    public int TotalMethodsWithIl => Modules.Sum(m => m.MethodsWithIl);
}

/// Snapshot-attaches to a .NET process and captures each loaded managed module's
/// in-memory image, reconstructing a loadable assembly with AsmResolver.
public static class Dumper
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// Capture all managed modules of process `pid` into `outDir`. When
    /// `reconstruct` is false only the raw images are written (faster; used when
    /// the caller only wants the decrypted bytes for its own tooling).
    public static DumpResult Snapshot(int pid, string outDir, bool reconstruct = true)
    {
        Directory.CreateDirectory(outDir);
        using DataTarget dt = DataTarget.CreateSnapshotAndAttach(pid);
        return Capture(dt, pid, outDir, reconstruct);
    }

    /// Capture from a previously-collected process dump file.
    public static DumpResult FromDump(string dumpFile, string outDir, bool reconstruct = true)
    {
        Directory.CreateDirectory(outDir);
        using DataTarget dt = DataTarget.LoadDump(dumpFile);
        return Capture(dt, 0, outDir, reconstruct);
    }

    private static DumpResult Capture(DataTarget dt, int pid, string outDir, bool reconstruct)
    {
        if (dt.ClrVersions.Length == 0)
        {
            throw new InvalidOperationException("no CLR found in the target (is it a .NET process?)");
        }
        ClrInfo clrInfo = dt.ClrVersions[0];
        using ClrRuntime runtime = clrInfo.CreateRuntime();

        var result = new DumpResult
        {
            Pid = pid,
            Runtime = clrInfo.Version.ToString(),
            OutDir = outDir,
        };

        var seen = new HashSet<ulong>();
        foreach (ClrModule module in runtime.EnumerateModules())
        {
            if (module.ImageBase == 0 || !seen.Add(module.ImageBase))
            {
                continue;
            }
            var entry = new ModuleEntry
            {
                Name = module.Name ?? "<anonymous>",
                Assembly = module.AssemblyName ?? "",
                ImageBase = module.ImageBase,
                Size = module.Size,
                IsDynamic = module.IsDynamic,
            };
            try
            {
                CaptureModule(dt, module, outDir, entry, reconstruct);
            }
            catch (Exception ex)
            {
                entry.Note = $"capture failed: {ex.GetType().Name}: {ex.Message}";
            }
            result.Modules.Add(entry);
        }

        File.WriteAllText(Path.Combine(outDir, "manifest.json"), JsonSerializer.Serialize(result, JsonOpts));
        return result;
    }

    private static void CaptureModule(DataTarget dt, ClrModule module, string outDir, ModuleEntry entry, bool reconstruct)
    {
        if (module.IsDynamic || module.Size == 0 || module.Size > 256 * 1024 * 1024)
        {
            entry.Note = module.IsDynamic ? "dynamic module (no on-disk image)" : $"skipped: implausible size {module.Size}";
            return;
        }

        // Read the module's *mapped* image straight out of the target's address
        // space — for a NecroBit target this is the decrypted body.
        var buffer = new byte[module.Size];
        int read = dt.DataReader.Read(module.ImageBase, buffer);
        if (read <= 0)
        {
            entry.Note = "could not read module memory";
            return;
        }
        if (read < buffer.Length)
        {
            Array.Resize(ref buffer, read);
        }

        string safe = SafeName(module.Name, module.ImageBase);
        string rawPath = Path.Combine(outDir, safe + ".bin");
        File.WriteAllBytes(rawPath, buffer);
        entry.RawImage = safe + ".bin";

        if (!reconstruct)
        {
            return;
        }

        // Parse the mapped image and rewrite a clean, file-layout assembly.
        var source = new ByteArrayDataSource(buffer);
        PEFile peFile = PEFile.FromDataSource(source, PEMappingMode.Mapped);
        ModuleDefinition asm = ModuleDefinition.FromFile(peFile);

        entry.MethodsWithIl = asm.GetAllTypes().SelectMany(t => t.Methods).Count(m => m.CilMethodBody is not null);
        string dllPath = Path.Combine(outDir, safe + ".dll");
        asm.Write(dllPath);
        entry.Reconstructed = safe + ".dll";
    }

    /// Turn a module name into a filesystem-safe stem, disambiguated by base.
    public static string SafeName(string? name, ulong imageBase)
    {
        string stem = string.IsNullOrEmpty(name) ? "module" : Path.GetFileNameWithoutExtension(name);
        foreach (char c in Path.GetInvalidFileNameChars())
        {
            stem = stem.Replace(c, '_');
        }
        if (stem.Length == 0)
        {
            stem = "module";
        }
        return $"{stem}_{imageBase:x}";
    }
}
