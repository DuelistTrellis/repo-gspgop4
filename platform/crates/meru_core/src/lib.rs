//! `meru_core` — the platform centre (plan §3, R1): the case/artifact/pipeline
//! domain model plus the orchestrator, engine registry + auto-select, a
//! content-addressed artifact store, and the event bus.
//!
//! It is deliberately GUI-agnostic and headless-capable: `meru_host` (C-ABI) and
//! any CLI drive the exact same `Core`.

mod builtin;
pub mod caps;
pub mod engine;
pub mod events;
pub mod selftest;
pub mod store;

pub use selftest::{ModuleResult, TargetSelftest};

pub use engine::{auto_select, provider_ring, Engine, EngineRegistry, StageCtx, PROVIDER_PREFERENCE};
pub use events::EventBus;
pub use store::ArtifactStore;

use meru_abi::{
    Case, CaseConfig, EngineInfo, HostCaps, Pipeline, ProviderInfo, Ring, RunRequest, RunResult,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Semantic version of the platform ABI/host.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The platform core. One instance is created by `meru_host` and lives for the
/// process lifetime. All methods are safe to call concurrently.
pub struct Core {
    registry: Mutex<EngineRegistry>,
    store: ArtifactStore,
    bus: EventBus,
    caps: HostCaps,
    cases: Mutex<BTreeMap<String, Case>>,
    next_id: AtomicU64,
}

impl Core {
    /// Build a core rooted at `store_root`, registering the built-in engines
    /// (`identify`, `process`, `analysis`) and probing host capabilities.
    pub fn new<P: AsRef<std::path::Path>>(store_root: P) -> Self {
        let mut reg = EngineRegistry::new();
        reg.register(std::sync::Arc::new(builtin::IdentifyEngine));
        reg.register(std::sync::Arc::new(builtin::ProcessEngine));
        reg.register(std::sync::Arc::new(builtin::AnalysisEngine));
        Core {
            registry: Mutex::new(reg),
            store: ArtifactStore::new(store_root),
            bus: EventBus::new(),
            caps: caps::detect(),
            cases: Mutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
        }
    }

    /// Register (or replace) an engine plugin.
    pub fn register_engine(&self, engine: std::sync::Arc<dyn Engine>) {
        self.registry.lock().unwrap().register(engine);
    }

    pub fn caps(&self) -> &HostCaps {
        &self.caps
    }

    pub fn bus(&self) -> &EventBus {
        &self.bus
    }

    pub fn engines(&self) -> Vec<EngineInfo> {
        self.registry.lock().unwrap().infos()
    }

    /// Sandbox providers derived from host capabilities. ring 0/-1 providers are
    /// reported as *unavailable* until their driver/VMM is loaded, with a reason
    /// in `detail`, so the GUI can grey them out (D08).
    pub fn providers(&self) -> Vec<ProviderInfo> {
        let c = &self.caps;
        vec![
            ProviderInfo {
                kind: "Hypervisor".into(),
                ring: Ring::Hypervisor,
                available: false,
                detail: if c.vmx || c.svm {
                    "CPU supports VT-x/AMD-V; ring-1 VMM not loaded (Phase 7)".into()
                } else {
                    "no VT-x/AMD-V on this CPU".into()
                },
            },
            ProviderInfo {
                kind: "KernelMonitor".into(),
                ring: Ring::Kernel,
                available: false,
                detail: "requires the ring-0 driver (Phase 6)".into(),
            },
            ProviderInfo {
                kind: "WindowsSandbox".into(),
                ring: Ring::User,
                available: c.windows_sandbox,
                detail: if c.windows_sandbox { "WindowsSandbox.exe present".into() } else { "Windows Sandbox feature not installed".into() },
            },
            ProviderInfo {
                kind: "SandboxiePlus".into(),
                ring: Ring::User,
                available: c.sandboxie,
                detail: if c.sandboxie { "Sandboxie service present".into() } else { "Sandboxie not installed".into() },
            },
            ProviderInfo {
                kind: "Process".into(),
                ring: Ring::User,
                available: true,
                detail: "always available (weak isolation)".into(),
            },
        ]
    }

    /// Open a new case from config; assigns an id and records it.
    pub fn open_case(&self, cfg: CaseConfig) -> Case {
        let id = format!("case-{}", self.next_id.fetch_add(1, Ordering::SeqCst));
        let case = Case {
            id: id.clone(),
            target_path: cfg.target_path,
            config: cfg.config,
            artifacts: Vec::new(),
            report: Default::default(),
            history: vec![format!("opened {id}")],
        };
        self.cases.lock().unwrap().insert(id, case.clone());
        case
    }

    pub fn get_case(&self, id: &str) -> Option<Case> {
        self.cases.lock().unwrap().get(id).cloned()
    }

    /// Run a pipeline against an opened case. Implements the orchestrator as a
    /// small state machine with best-effort skip of missing engines and a hard
    /// stop (with `error` set) on the first stage failure (plan D09).
    pub fn run_pipeline(&self, req: RunRequest) -> RunResult {
        let mut result = RunResult { case_id: req.case_id.clone(), ..Default::default() };

        let mut case = match self.get_case(&req.case_id) {
            Some(c) => c,
            None => {
                result.error = Some(format!("unknown case_id '{}'", req.case_id));
                return result;
            }
        };

        let pipeline: Pipeline = req.pipeline.clone().unwrap_or_else(Pipeline::default_oneclick);
        let reg = self.registry.lock().unwrap();

        for stage in &pipeline.stages {
            let engine = match reg.get(&stage.engine) {
                Some(e) => e,
                None => {
                    // Missing engine is a soft skip: the default pipeline may name
                    // engines (analysis/unprotect) that a minimal build lacks.
                    result.log.push_str(&format!("[skip] engine '{}' not registered\n", stage.engine));
                    continue;
                }
            };
            result.stages_run.push(format!("{}::{}", stage.engine, stage.op));
            let mut ctx = StageCtx {
                case: &mut case,
                store: &self.store,
                bus: &self.bus,
                features: &req.features,
                timeout_secs: req.timeout_secs,
                block_network: req.block_network,
                result: &mut result,
            };
            if let Err(e) = engine.run_stage(&mut ctx, stage) {
                result.error = Some(e);
                break; // hard stop; teardown is a no-op for ring-3 Phase 0 engines
            }
        }
        drop(reg);

        // Persist accumulated artifacts/report back onto the case.
        case.artifacts.extend(result.artifacts.iter().cloned());
        case.history.push(format!("ran pipeline: {} stage(s)", result.stages_run.len()));
        self.cases.lock().unwrap().insert(case.id.clone(), case);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meru_abi::{Stage, RunFeatures};

    fn tmp_core() -> Core {
        let root = std::env::temp_dir().join(format!("meru-core-{}-{}", std::process::id(), fastid()));
        Core::new(root)
    }
    fn fastid() -> u64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64
    }

    #[test]
    fn builtin_engines_registered() {
        let core = tmp_core();
        let names: Vec<_> = core.engines().into_iter().map(|e| e.name).collect();
        assert!(names.contains(&"identify".to_string()));
        assert!(names.contains(&"process".to_string()));
        assert!(names.contains(&"analysis".to_string()));
    }

    #[test]
    fn process_always_available_provider() {
        let core = tmp_core();
        let provs = core.providers();
        let proc = provs.iter().find(|p| p.kind == "Process").unwrap();
        assert!(proc.available);
    }

    #[cfg(windows)]
    #[test]
    fn echo_pipeline_runs() {
        let core = tmp_core();
        let case = core.open_case(CaseConfig { target_path: "cmd".into(), config: Default::default() });
        let mut params = BTreeMap::new();
        params.insert("cmd".into(), "cmd".into());
        params.insert("args".into(), "/c\necho meru-ok".into());
        let pipeline = Pipeline {
            stages: vec![
                Stage { engine: "process".into(), op: "run".into(), params },
                Stage { engine: "analysis".into(), op: "report".into(), params: Default::default() },
            ],
        };
        let req = RunRequest {
            case_id: case.id.clone(),
            pipeline: Some(pipeline),
            features: RunFeatures::default(),
            timeout_secs: 15,
            block_network: true,
            provider: None,
        };
        let res = core.run_pipeline(req);
        assert!(res.error.is_none(), "error: {:?}", res.error);
        assert_eq!(core.get_case(&case.id).unwrap().config.get("process.exit_code").map(|s| s.as_str()), Some("0"));
        assert!(res.log.contains("meru-ok"), "log was: {}", res.log);
    }

    #[cfg(not(windows))]
    #[test]
    fn echo_pipeline_runs() {
        let core = tmp_core();
        let case = core.open_case(CaseConfig { target_path: "/bin/echo".into(), config: Default::default() });
        let mut params = BTreeMap::new();
        params.insert("cmd".into(), "/bin/echo".into());
        params.insert("args".into(), "meru-ok".into());
        let pipeline = Pipeline {
            stages: vec![
                Stage { engine: "process".into(), op: "run".into(), params },
                Stage { engine: "analysis".into(), op: "report".into(), params: Default::default() },
            ],
        };
        let req = RunRequest {
            case_id: case.id.clone(),
            pipeline: Some(pipeline),
            features: RunFeatures::default(),
            timeout_secs: 15,
            block_network: true,
            provider: None,
        };
        let res = core.run_pipeline(req);
        assert!(res.error.is_none(), "error: {:?}", res.error);
        assert!(res.log.contains("meru-ok"), "log was: {}", res.log);
    }

    #[test]
    fn unknown_case_errors() {
        let core = tmp_core();
        let res = core.run_pipeline(RunRequest { case_id: "nope".into(), ..Default::default() });
        assert!(res.error.is_some());
    }
}
