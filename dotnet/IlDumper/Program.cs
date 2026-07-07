using MeruDevTools.IlDumper;

// CLI driven by the Rust `dotnet_agent` engine (and usable standalone).
//   IlDumper --pid <n> --out <dir> [--raw-only]
//   IlDumper --dump <file> --out <dir> [--raw-only]
//   IlDumper --reemit <assembly> --ir <ir.json> [--out-file <deobf.dll>] [--allow-unverified]
// Prints the manifest JSON to stdout on success; a { "error": ... } object and a
// non-zero exit code on failure.

static int Fail(string msg)
{
    Console.Error.WriteLine(System.Text.Json.JsonSerializer.Serialize(new { error = msg }));
    return 2;
}

var opts = new Dictionary<string, string>();
bool rawOnly = false;
bool allowUnverified = false;
for (int i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--raw-only":
            rawOnly = true;
            break;
        case "--allow-unverified":
            allowUnverified = true;
            break;
        case "--pid" or "--dump" or "--out" or "--reemit" or "--ir" or "--out-file" when i + 1 < args.Length:
            opts[args[i].TrimStart('-')] = args[++i];
            break;
        default:
            return Fail($"unknown or incomplete argument '{args[i]}'");
    }
}

// Re-emit mode: rewrite recovered clean CIL back into a target assembly.
if (opts.TryGetValue("reemit", out string? reemitAsm))
{
    if (!opts.TryGetValue("ir", out string? irPath))
    {
        return Fail("--reemit requires --ir <ir.json>");
    }
    try
    {
        opts.TryGetValue("out-file", out string? outFile);
        Reemitter.RewriteResult r = Reemitter.RewriteFromFile(
            reemitAsm, irPath, outFile, requireVerified: !allowUnverified);
        Console.Error.WriteLine($"[ildumper] reemit -> {r.Output} ({r.Methods.Count} method(s))");
        Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(r));
        return 0;
    }
    catch (Exception ex)
    {
        return Fail($"{ex.GetType().Name}: {ex.Message}");
    }
}

if (!opts.TryGetValue("out", out string? outDir))
{
    return Fail("--out <dir> is required");
}

try
{
    DumpResult result;
    if (opts.TryGetValue("pid", out string? pidStr))
    {
        if (!int.TryParse(pidStr, out int pid))
        {
            return Fail($"invalid --pid '{pidStr}'");
        }
        result = Dumper.Snapshot(pid, outDir, reconstruct: !rawOnly);
    }
    else if (opts.TryGetValue("dump", out string? dumpFile))
    {
        result = Dumper.FromDump(dumpFile, outDir, reconstruct: !rawOnly);
    }
    else
    {
        return Fail("one of --pid or --dump is required");
    }

    Console.Error.WriteLine(
        $"[ildumper] modules={result.Modules.Count} reconstructed={result.ReconstructedCount} methodsWithIl={result.TotalMethodsWithIl}");
    Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(result));
    return 0;
}
catch (Exception ex)
{
    return Fail($"{ex.GetType().Name}: {ex.Message}");
}
