using System.Text.Json.Serialization;

namespace MeruDevTools.Host;

// Managed mirrors of the meru_abi serde contracts (plan §8.2). JSON uses
// snake_case field names and PascalCase enum variant names; see MeruJson for the
// serializer options that make these round-trip with the Rust side.

public enum Ring
{
    Hypervisor,
    Kernel,
    User,
    Remote,
}

public enum ArtifactKind
{
    MappedImage,
    ManagedAssembly,
    IlMethod,
    OptableBlob,
    MemoryRegion,
    Trace,
    Report,
    Decompiled,
    File,
}

public sealed class Artifact
{
    public ArtifactKind Kind { get; set; }
    public string Path { get; set; } = "";
    public ulong Va { get; set; }
    public ulong Size { get; set; }
    public string Sha256 { get; set; } = "";
    public string Engine { get; set; } = "";
    public string? Module { get; set; }
}

public sealed class Stage
{
    public string Engine { get; set; } = "";
    public string Op { get; set; } = "";
    public Dictionary<string, string> Params { get; set; } = new();
}

public sealed class Pipeline
{
    public List<Stage> Stages { get; set; } = new();
}

public sealed class BehaviorTrace
{
    public List<string> FilesWritten { get; set; } = new();
    public List<string> RegistryKeys { get; set; } = new();
    public List<string> ProcessesSpawned { get; set; } = new();
    public List<string> NetworkEndpoints { get; set; } = new();
    public List<string> LoadedModules { get; set; } = new();
    public List<string> ApiCalls { get; set; } = new();
    public List<string> Syscalls { get; set; } = new();
    public List<string> YaraHits { get; set; } = new();
}

public sealed class AnalysisReport
{
    public string Verdict { get; set; } = "";
    public List<string> AttackTechniques { get; set; } = new();
    public List<string> YaraHits { get; set; } = new();
    public List<string> SigmaHits { get; set; } = new();
    public float Score { get; set; }
}

public sealed class Case
{
    public string Id { get; set; } = "";
    public string TargetPath { get; set; } = "";
    public Dictionary<string, string> Config { get; set; } = new();
    public List<Artifact> Artifacts { get; set; } = new();
    public AnalysisReport Report { get; set; } = new();
    public List<string> History { get; set; } = new();
}

public sealed class RunFeatures
{
    public bool Ipt { get; set; }
    public bool Altp2m { get; set; }
    public bool DotnetIl { get; set; }
    public bool SnapshotFuzz { get; set; }
    public bool Ttd { get; set; }
    public bool NetSim { get; set; }
}

public sealed class CaseConfig
{
    public string TargetPath { get; set; } = "";
    public Dictionary<string, string> Config { get; set; } = new();
}

public sealed class RunRequest
{
    public string CaseId { get; set; } = "";
    public Pipeline? Pipeline { get; set; }
    public RunFeatures Features { get; set; } = new();
    public ulong TimeoutSecs { get; set; }
    public bool BlockNetwork { get; set; } = true;
    public string? Provider { get; set; }
}

public sealed class RunResult
{
    public string CaseId { get; set; } = "";
    public List<string> StagesRun { get; set; } = new();
    public List<Artifact> Artifacts { get; set; } = new();
    public BehaviorTrace Trace { get; set; } = new();
    public AnalysisReport Report { get; set; } = new();
    public string Log { get; set; } = "";
    public string? Error { get; set; }
}

public sealed class EngineInfo
{
    public string Name { get; set; } = "";
    public Ring Ring { get; set; }
    public List<string> Capabilities { get; set; } = new();
    public bool Available { get; set; }
    public string Detail { get; set; } = "";
}

public sealed class ProviderInfo
{
    public string Kind { get; set; } = "";
    public Ring Ring { get; set; }
    public bool Available { get; set; }
    public string Detail { get; set; } = "";
}

// Target self-test (backs the GUI "Test" button; mirrors meru_core::selftest).

public sealed class ModuleResult
{
    public string Engine { get; set; } = "";
    public Ring Ring { get; set; }
    public string Op { get; set; } = "";
    public bool Available { get; set; }
    /// <summary>"pass", "skip" or "fail".</summary>
    public string Status { get; set; } = "";
    public string Detail { get; set; } = "";
    public ulong ElapsedMs { get; set; }
    public int Artifacts { get; set; }
    public string LogTail { get; set; } = "";
}

public sealed class TargetSelftest
{
    public string Target { get; set; } = "";
    public int Pass { get; set; }
    public int Skip { get; set; }
    public int Fail { get; set; }
    public List<ModuleResult> Modules { get; set; } = new();
}

public sealed class HostCaps
{
    public string Os { get; set; } = "";
    public string Arch { get; set; } = "";
    public string CpuVendor { get; set; } = "";
    public string CpuModel { get; set; } = "";
    public bool Vmx { get; set; }
    public bool Svm { get; set; }
    public bool EptOrNpt { get; set; }
    public bool IntelPt { get; set; }
    public bool Vmfunc { get; set; }
    public bool Ve { get; set; }
    public bool Bts { get; set; }
    public int LbrDepth { get; set; }
    public bool WindowsSandbox { get; set; }
    public bool Sandboxie { get; set; }
    public bool HypervPresent { get; set; }
    public string Detail { get; set; } = "";
}

public sealed class SmmPingResult
{
    public bool Alive { get; set; }
    public uint Version { get; set; }
    public uint Capabilities { get; set; }
}

public sealed class SmmReadResult
{
    public bool Success { get; set; }
    public byte[] Data { get; set; } = Array.Empty<byte>();
    public string Error { get; set; } = "";
}

public sealed class Event
{
    public ulong TsTsc { get; set; }
    public uint Cpu { get; set; }
    public string Kind { get; set; } = "";
    public Ring Ring { get; set; }
    [JsonPropertyName("data")]
    public System.Text.Json.JsonElement Data { get; set; }
}
