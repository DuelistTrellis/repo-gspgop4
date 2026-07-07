//! `meru_abi` — the shared, serde-serializable data contracts for the whole
//! MeruDevTools platform (plan §8.2).
//!
//! Every layer speaks these types: the Rust core (`meru_core`), the C-ABI host
//! (`meru_host`), the C# GUI/bridge, and the engine plugins. Keeping them in one
//! small dependency-light crate guarantees the on-the-wire JSON is identical on
//! both sides of the C-ABI boundary.
//!
//! Field names are `snake_case`; the C# side deserializes case-insensitively with
//! a snake_case naming policy, so the same JSON round-trips both ways.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Privilege level a provider/engine executes at. Encoded as the signed ring
/// number so `-1` (hypervisor) and `0` (kernel) are representable directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ring {
    /// ring -1 — hardware VMM (VT-x/AMD-V).
    Hypervisor,
    /// ring 0 — kernel driver / minifilter.
    Kernel,
    /// ring 3 — user mode.
    User,
    /// off-box (cloud / remote sandbox).
    Remote,
}

impl Ring {
    /// The conventional signed ring number (`-1`, `0`, `3`; remote = `3`).
    pub fn number(self) -> i32 {
        match self {
            Ring::Hypervisor => -1,
            Ring::Kernel => 0,
            Ring::User | Ring::Remote => 3,
        }
    }
}

// ---------------------------------------------------------------------------
// Artifacts — typed, content-addressed objects produced by engines (plan §3).
// ---------------------------------------------------------------------------

/// The kind of a produced artifact. Drives automatic stage wiring
/// (e.g. a `MappedImage`/`OptableBlob` feeds the `unprotect` devirt stage, D10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArtifactKind {
    MappedImage,
    ManagedAssembly,
    IlMethod,
    OptableBlob,
    MemoryRegion,
    Trace,
    Report,
    Decompiled,
    /// generic file with no richer platform meaning.
    File,
}

/// A single artifact: a file on disk plus provenance/metadata (plan §8.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Artifact {
    pub kind: ArtifactKind,
    /// absolute path inside the case's artifact store.
    pub path: String,
    /// virtual address the artifact was captured at (0 if not applicable).
    #[serde(default)]
    pub va: u64,
    #[serde(default)]
    pub size: u64,
    /// lowercase hex SHA-256 of the content (content-addressable id, R3).
    #[serde(default)]
    pub sha256: String,
    /// name of the engine that produced it.
    #[serde(default)]
    pub engine: String,
    /// originating module (e.g. the mapped image / assembly), if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
}

// ---------------------------------------------------------------------------
// Pipeline — a declarative graph of stages (plan R4: pipeline is data, not code).
// ---------------------------------------------------------------------------

/// One stage of a pipeline: invoke `op` on `engine` with `params`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stage {
    pub engine: String,
    pub op: String,
    #[serde(default)]
    pub params: BTreeMap<String, String>,
}

/// A declarative, ordered list of stages. Kept intentionally simple (a linear
/// chain) for Phase 0; branching graphs layer on top without an ABI change.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Pipeline {
    pub stages: Vec<Stage>,
}

impl Pipeline {
    /// The default "one button" pipeline: identify → run → analyze → report.
    /// `identify` and `analyze`/`report` degrade to no-ops when the corresponding
    /// engines are absent, so this is always runnable.
    pub fn default_oneclick() -> Self {
        Pipeline {
            stages: vec![
                Stage { engine: "identify".into(), op: "scan".into(), params: BTreeMap::new() },
                Stage { engine: "process".into(), op: "run".into(), params: BTreeMap::new() },
                Stage { engine: "analysis".into(), op: "report".into(), params: BTreeMap::new() },
            ],
        }
    }
}

// ---------------------------------------------------------------------------
// Behaviour trace + analysis report (plan §8.2).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BehaviorTrace {
    #[serde(default)]
    pub files_written: Vec<String>,
    #[serde(default)]
    pub registry_keys: Vec<String>,
    #[serde(default)]
    pub processes_spawned: Vec<String>,
    #[serde(default)]
    pub network_endpoints: Vec<String>,
    #[serde(default)]
    pub loaded_modules: Vec<String>,
    #[serde(default)]
    pub api_calls: Vec<String>,
    #[serde(default)]
    pub syscalls: Vec<String>,
    #[serde(default)]
    pub yara_hits: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AnalysisReport {
    #[serde(default)]
    pub verdict: String,
    #[serde(default)]
    pub attack_techniques: Vec<String>,
    #[serde(default)]
    pub yara_hits: Vec<String>,
    #[serde(default)]
    pub sigma_hits: Vec<String>,
    #[serde(default)]
    pub score: f32,
}

// ---------------------------------------------------------------------------
// Case, run request/result (plan §8.2).
// ---------------------------------------------------------------------------

/// A "case": the unit of investigation — one target plus everything derived.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Case {
    pub id: String,
    pub target_path: String,
    #[serde(default)]
    pub config: BTreeMap<String, String>,
    #[serde(default)]
    pub artifacts: Vec<Artifact>,
    #[serde(default)]
    pub report: AnalysisReport,
    #[serde(default)]
    pub history: Vec<String>,
}

/// Optional advanced-capability toggles for a run (plan §8.2 `features`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunFeatures {
    #[serde(default)]
    pub ipt: bool,
    #[serde(default)]
    pub altp2m: bool,
    #[serde(default)]
    pub dotnet_il: bool,
    #[serde(default)]
    pub snapshot_fuzz: bool,
    #[serde(default)]
    pub ttd: bool,
    #[serde(default)]
    pub net_sim: bool,
}

/// A request to open a case (config to seed a new `Case`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CaseConfig {
    pub target_path: String,
    #[serde(default)]
    pub config: BTreeMap<String, String>,
}

/// A request to run a pipeline on an already-opened case.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunRequest {
    pub case_id: String,
    /// explicit pipeline; when `None` the default one-click pipeline is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipeline: Option<Pipeline>,
    #[serde(default)]
    pub features: RunFeatures,
    #[serde(default)]
    pub timeout_secs: u64,
    #[serde(default = "default_true")]
    pub block_network: bool,
    /// force a specific sandbox provider; `None` = auto-select strongest (D07).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
}

fn default_true() -> bool {
    true
}

/// The result of running a pipeline (plan §8.2).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunResult {
    pub case_id: String,
    #[serde(default)]
    pub stages_run: Vec<String>,
    #[serde(default)]
    pub artifacts: Vec<Artifact>,
    #[serde(default)]
    pub trace: BehaviorTrace,
    #[serde(default)]
    pub report: AnalysisReport,
    #[serde(default)]
    pub log: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

// ---------------------------------------------------------------------------
// Engine / provider descriptors + host capabilities (plan §8.1).
// ---------------------------------------------------------------------------

/// A registered engine and what it can do (`meru_engines_json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineInfo {
    pub name: String,
    pub ring: Ring,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub available: bool,
    #[serde(default)]
    pub detail: String,
}

/// A sandbox provider descriptor for auto-selection (plan §Appendix A, D07).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderInfo {
    pub kind: String,
    pub ring: Ring,
    pub available: bool,
    #[serde(default)]
    pub detail: String,
}

/// Host hardware/OS capabilities — the single source of truth the GUI uses to
/// grey out unavailable paths and the core uses to pick a fast path (D08).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostCaps {
    pub os: String,
    pub arch: String,
    /// CPU vendor string ("GenuineIntel"/"AuthenticAMD"/…).
    #[serde(default)]
    pub cpu_vendor: String,
    #[serde(default)]
    pub vmx: bool,
    #[serde(default)]
    pub svm: bool,
    #[serde(default)]
    pub ept_or_npt: bool,
    #[serde(default)]
    pub intel_pt: bool,
    #[serde(default)]
    pub windows_sandbox: bool,
    #[serde(default)]
    pub sandboxie: bool,
    #[serde(default)]
    pub hyperv_present: bool,
    #[serde(default)]
    pub detail: String,
}

/// A live event pushed to subscribers (timeline/progress/findings, plan §8.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    /// TSC timestamp when the source is ring -1/0; wall-clock millis for ring 3.
    pub ts_tsc: u64,
    #[serde(default)]
    pub cpu: u32,
    pub kind: String,
    pub ring: Ring,
    #[serde(default)]
    pub data: serde_json::Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip<T>(v: &T) -> T
    where
        T: Serialize + for<'de> Deserialize<'de>,
    {
        let s = serde_json::to_string(v).expect("serialize");
        serde_json::from_str(&s).expect("deserialize")
    }

    #[test]
    fn ring_numbers() {
        assert_eq!(Ring::Hypervisor.number(), -1);
        assert_eq!(Ring::Kernel.number(), 0);
        assert_eq!(Ring::User.number(), 3);
    }

    #[test]
    fn run_result_roundtrip() {
        let r = RunResult {
            case_id: "case-1".into(),
            stages_run: vec!["identify".into(), "process".into()],
            artifacts: vec![Artifact {
                kind: ArtifactKind::MappedImage,
                path: "store/ab/cd.bin".into(),
                va: 0x140000000,
                size: 4096,
                sha256: "abcd".into(),
                engine: "sandbox".into(),
                module: Some("target.exe".into()),
            }],
            log: "hello".into(),
            ..Default::default()
        };
        let back = roundtrip(&r);
        assert_eq!(back.case_id, "case-1");
        assert_eq!(back.artifacts.len(), 1);
        assert_eq!(back.artifacts[0].va, 0x140000000);
        assert!(matches!(back.artifacts[0].kind, ArtifactKind::MappedImage));
    }

    #[test]
    fn default_pipeline_shape() {
        let p = Pipeline::default_oneclick();
        assert_eq!(p.stages.len(), 3);
        assert_eq!(p.stages[0].engine, "identify");
        let back = roundtrip(&p);
        assert_eq!(back.stages[1].op, "run");
    }

    #[test]
    fn run_request_defaults() {
        // block_network must default to true (safety, D29) when absent from JSON.
        let req: RunRequest = serde_json::from_str(r#"{"case_id":"c"}"#).unwrap();
        assert!(req.block_network);
        assert!(req.pipeline.is_none());
        assert_eq!(req.timeout_secs, 0);
    }

    #[test]
    fn host_caps_roundtrip() {
        let c = HostCaps {
            os: "windows".into(),
            arch: "x86_64".into(),
            cpu_vendor: "GenuineIntel".into(),
            vmx: true,
            ept_or_npt: true,
            ..Default::default()
        };
        let back = roundtrip(&c);
        assert!(back.vmx);
        assert!(!back.svm);
    }
}
