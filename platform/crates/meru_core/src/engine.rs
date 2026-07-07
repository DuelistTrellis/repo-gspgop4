//! Engine plugin contract + registry (plan D07: one trait for every engine /
//! provider, a registry, and "strongest available" auto-selection).

use crate::events::EventBus;
use crate::store::ArtifactStore;
use meru_abi::{Case, EngineInfo, Event, Ring, RunFeatures, RunResult, Stage};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Everything an engine needs while executing one pipeline stage. Engines read
/// the case + inputs and append artifacts/trace/log to the running `result`.
pub struct StageCtx<'a> {
    pub case: &'a mut Case,
    pub store: &'a ArtifactStore,
    pub bus: &'a EventBus,
    pub features: &'a RunFeatures,
    pub timeout_secs: u64,
    pub block_network: bool,
    pub result: &'a mut RunResult,
}

impl<'a> StageCtx<'a> {
    /// Append a line to the run log and mirror it onto the event bus.
    pub fn log(&mut self, ring: Ring, kind: &str, line: &str) {
        self.result.log.push_str(line);
        self.result.log.push('\n');
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        self.bus.publish(&Event {
            ts_tsc: ts,
            cpu: 0,
            kind: kind.to_string(),
            ring,
            data: serde_json::json!({ "msg": line }),
        });
    }
}

/// An analysis/sandbox engine plugin. Implementations must be cheap to keep
/// around and safe to call from any thread.
pub trait Engine: Send + Sync {
    fn name(&self) -> &str;
    fn info(&self) -> EngineInfo;
    /// Execute one stage. Returning `Err` records a stage error but does not by
    /// itself abort the pipeline (the orchestrator decides).
    fn run_stage(&self, ctx: &mut StageCtx, stage: &Stage) -> Result<(), String>;
}

/// Registry of engines keyed by name, preserving insertion order for stable
/// `engines_json` output.
#[derive(Default)]
pub struct EngineRegistry {
    order: Vec<String>,
    map: BTreeMap<String, Arc<dyn Engine>>,
}

impl EngineRegistry {
    pub fn new() -> Self {
        EngineRegistry::default()
    }

    pub fn register(&mut self, engine: Arc<dyn Engine>) {
        let name = engine.name().to_string();
        if !self.map.contains_key(&name) {
            self.order.push(name.clone());
        }
        self.map.insert(name, engine);
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn Engine>> {
        self.map.get(name).cloned()
    }

    pub fn infos(&self) -> Vec<EngineInfo> {
        self.order
            .iter()
            .filter_map(|n| self.map.get(n))
            .map(|e| e.info())
            .collect()
    }
}

/// Sandbox-provider preference order for auto-selection (plan D07, Appendix A):
/// Hypervisor > KernelMonitor > WindowsSandbox > SandboxiePlus > Process.
pub const PROVIDER_PREFERENCE: &[&str] = &[
    "Hypervisor",
    "KernelMonitor",
    "WindowsSandbox",
    "SandboxiePlus",
    "Process",
];

/// Given the available providers, return the strongest one by the preference
/// order. Providers not in the table sort last (alphabetically).
pub fn auto_select(available: &[meru_abi::ProviderInfo]) -> Option<&meru_abi::ProviderInfo> {
    available
        .iter()
        .filter(|p| p.available)
        .min_by_key(|p| {
            PROVIDER_PREFERENCE
                .iter()
                .position(|k| *k == p.kind)
                .unwrap_or(PROVIDER_PREFERENCE.len())
        })
}

/// Rings a well-known provider kind runs at (used to build `ProviderInfo`).
pub fn provider_ring(kind: &str) -> Ring {
    match kind {
        "Hypervisor" => Ring::Hypervisor,
        "KernelMonitor" => Ring::Kernel,
        "Cape" | "AnyRun" => Ring::Remote,
        _ => Ring::User,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meru_abi::ProviderInfo;

    fn p(kind: &str, available: bool) -> ProviderInfo {
        ProviderInfo { kind: kind.into(), ring: provider_ring(kind), available, detail: String::new() }
    }

    #[test]
    fn picks_strongest_available() {
        let list = vec![p("Process", true), p("WindowsSandbox", true), p("Hypervisor", false)];
        let sel = auto_select(&list).unwrap();
        assert_eq!(sel.kind, "WindowsSandbox");
    }

    #[test]
    fn falls_back_to_process() {
        let list = vec![p("Process", true), p("Hypervisor", false), p("WindowsSandbox", false)];
        assert_eq!(auto_select(&list).unwrap().kind, "Process");
    }
}
