using System.Runtime.InteropServices;
using MeruDevTools.Host;
using Xunit;

namespace MeruDevTools.Host.Tests;

/// <summary>
/// Phase 0 DoD: C# talks to meru_host over the C-ABI, the default pipeline runs
/// an echo, and RunResult JSON parses correctly (plan §11 Phase 0, §16).
/// </summary>
public class BridgeTests
{
    [Fact]
    public void Version_IsNonEmpty()
    {
        Assert.False(string.IsNullOrWhiteSpace(MeruClient.Version()));
    }

    [Fact]
    public void Caps_ReportsOsAndArch()
    {
        var caps = MeruClient.Caps();
        Assert.False(string.IsNullOrEmpty(caps.Os));
        Assert.False(string.IsNullOrEmpty(caps.Arch));
    }

    [Fact]
    public void Engines_IncludeBuiltins()
    {
        var names = MeruClient.Engines().Select(e => e.Name).ToHashSet();
        Assert.Contains("identify", names);
        Assert.Contains("process", names);
        Assert.Contains("analysis", names);
    }

    [Fact]
    public void Providers_ProcessAlwaysAvailable()
    {
        var proc = MeruClient.Providers().Single(p => p.Kind == "Process");
        Assert.True(proc.Available);
    }

    [Fact]
    public void EchoPipeline_RunsAndParsesResult()
    {
        var (cmd, args) = RuntimeInformation.IsOSPlatform(OSPlatform.Windows)
            ? ("cmd", "/c\necho meru-ok")
            : ("/bin/echo", "meru-ok");

        var @case = MeruClient.OpenCase(new CaseConfig { TargetPath = cmd });
        Assert.StartsWith("case-", @case.Id);

        var request = new RunRequest
        {
            CaseId = @case.Id,
            TimeoutSecs = 15,
            BlockNetwork = true,
            Pipeline = new Pipeline
            {
                Stages =
                {
                    new Stage
                    {
                        Engine = "process",
                        Op = "run",
                        Params = new() { ["cmd"] = cmd, ["args"] = args },
                    },
                    new Stage { Engine = "analysis", Op = "report" },
                },
            },
        };

        var result = MeruClient.RunPipeline(request);

        Assert.Null(result.Error);
        Assert.Equal(@case.Id, result.CaseId);
        Assert.Contains("process::run", result.StagesRun);
        Assert.Contains("meru-ok", result.Log);
        Assert.Contains("exited code=0", result.Log);
        Assert.Contains(result.Trace.ProcessesSpawned, p => p.Contains("exit=0"));
        Assert.False(string.IsNullOrEmpty(result.Report.Verdict));
    }

    [Fact]
    public void DefaultPipeline_UsedWhenNoneSupplied()
    {
        var @case = MeruClient.OpenCase(new CaseConfig { TargetPath = "does-not-exist.bin" });
        var result = MeruClient.RunPipeline(new RunRequest { CaseId = @case.Id, TimeoutSecs = 10 });
        // identify is best-effort and should not hard-fail on a missing target;
        // the default pipeline still produces a parseable result.
        Assert.Equal(@case.Id, result.CaseId);
        Assert.NotNull(result.Trace);
    }
}
