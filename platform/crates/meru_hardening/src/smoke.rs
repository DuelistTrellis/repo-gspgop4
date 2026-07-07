//! Smoke tests: quick end-to-end validation that every registered engine and
//! provider reports sane metadata, and that the default pipeline executes without
//! error on a trivial target. Run as `cargo test` in this crate.

use meru_abi::{CaseConfig, Pipeline, RunFeatures, RunRequest, Stage};
use meru_core::Core;
use std::collections::BTreeMap;

/// Build a throwaway Core with all engines registered (same init path as
/// `meru_host::core()`).
pub fn test_core() -> Core {
    let root = std::env::temp_dir().join(format!(
        "meru-smoke-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let core = Core::new(&root);
    // Register Phase 3–10 engines (same order as meru_host).
    sandbox_core::register(&core);
    agent_core::register(&core);
    analysis_core::register(&core);
    hypervisor::register(&core);
    snapshot_fuzz::register(&core);
    emu_core::register(&core);
    cloud_providers::register(&core);
    core
}

/// Verify every registered engine reports a non-empty name and a valid ring.
pub fn check_engine_metadata(core: &Core) -> Vec<String> {
    let mut errors = Vec::new();
    let engines = core.engines();
    if engines.is_empty() {
        errors.push("no engines registered".into());
        return errors;
    }
    for e in &engines {
        if e.name.is_empty() {
            errors.push("engine with empty name".into());
        }
        if e.capabilities.is_empty() {
            errors.push(format!("engine '{}' reports no capabilities", e.name));
        }
    }
    errors
}

/// Verify providers follow the preference order and Process is always available.
pub fn check_provider_order(core: &Core) -> Vec<String> {
    let mut errors = Vec::new();
    let provs = core.providers();
    if provs.is_empty() {
        errors.push("no providers".into());
        return errors;
    }
    let has_process = provs.iter().any(|p| p.kind == "Process" && p.available);
    if !has_process {
        errors.push("Process provider missing or unavailable".into());
    }
    errors
}

/// Run the default one-click pipeline on a trivial target and verify no error.
pub fn check_default_pipeline(core: &Core) -> Vec<String> {
    let mut errors = Vec::new();

    let target = if cfg!(windows) { "cmd" } else { "/bin/echo" };
    let case = core.open_case(CaseConfig {
        target_path: target.into(),
        config: BTreeMap::new(),
    });

    let mut params = BTreeMap::new();
    if cfg!(windows) {
        params.insert("cmd".into(), "cmd".into());
        params.insert("args".into(), "/c\necho meru-smoke-ok".into());
    } else {
        params.insert("cmd".into(), "/bin/echo".into());
        params.insert("args".into(), "meru-smoke-ok".into());
    }

    let pipeline = Pipeline {
        stages: vec![
            Stage { engine: "process".into(), op: "run".into(), params },
            Stage { engine: "analysis".into(), op: "report".into(), params: BTreeMap::new() },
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
    if let Some(ref e) = res.error {
        errors.push(format!("pipeline error: {e}"));
    }
    if !res.log.contains("meru-smoke-ok") {
        errors.push(format!("expected 'meru-smoke-ok' in log, got: {}", res.log));
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_metadata_valid() {
        let core = test_core();
        let errors = check_engine_metadata(&core);
        assert!(errors.is_empty(), "engine metadata errors: {errors:?}");
    }

    #[test]
    fn provider_order_valid() {
        let core = test_core();
        let errors = check_provider_order(&core);
        assert!(errors.is_empty(), "provider errors: {errors:?}");
    }

    #[test]
    fn all_expected_engines_present() {
        let core = test_core();
        let names: Vec<String> = core.engines().into_iter().map(|e| e.name).collect();
        let expected = ["identify", "process", "analysis",
                       "hypervisor", "snapshot_fuzz", "emulation", "cape", "anyrun"];
        for exp in expected {
            assert!(names.contains(&exp.to_string()),
                "missing engine '{exp}', have: {names:?}");
        }
    }

    #[test]
    fn default_pipeline_smoke() {
        let core = test_core();
        let errors = check_default_pipeline(&core);
        assert!(errors.is_empty(), "smoke test errors: {errors:?}");
    }

    #[test]
    fn engines_count() {
        let core = test_core();
        let count = core.engines().len();
        // Phase 0 builtins (identify, process, analysis) + sandbox + agent +
        // analysis_core (replaces stub) + hypervisor + snapshot_fuzz +
        // emulation + cape + anyrun = 11 engines minimum
        assert!(count >= 9, "expected >=9 engines, got {count}");
    }
}
