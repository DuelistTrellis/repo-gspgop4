//! End-to-end: register the real analysis engine, run a pipeline against a
//! fixture, and assert the orchestrator produces a report + trace without error.

use std::collections::BTreeMap;

use meru_abi::{CaseConfig, Pipeline, RunFeatures, RunRequest, Stage};

fn tmp_core() -> meru_core::Core {
    use std::time::{SystemTime, UNIX_EPOCH};
    let id = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let root = std::env::temp_dir().join(format!("meru-e2e-{}-{id}", std::process::id()));
    let core = meru_core::Core::new(root);
    analysis_core::register(&core);
    emu_core::register(&core);
    core
}

fn fixture_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fixtures/hello.bin")
        .canonicalize()
        .expect("fixture must exist")
}

#[test]
fn analysis_engine_registered_after_wiring() {
    let core = tmp_core();
    let names: Vec<_> = core.engines().into_iter().map(|e| e.name).collect();
    assert!(names.contains(&"analysis".to_string()), "engines: {names:?}");
    assert!(names.contains(&"emulation".to_string()), "engines: {names:?}");
}

#[test]
fn identify_then_analysis_pipeline_produces_report() {
    let core = tmp_core();
    let target = fixture_path().to_string_lossy().into_owned();
    let case = core.open_case(CaseConfig { target_path: target, config: BTreeMap::new() });

    let pipeline = Pipeline {
        stages: vec![
            Stage { engine: "identify".into(), op: "scan".into(), params: BTreeMap::new() },
            Stage { engine: "analysis".into(), op: "report".into(), params: BTreeMap::new() },
        ],
    };
    let req = RunRequest {
        case_id: case.id.clone(),
        pipeline: Some(pipeline),
        features: RunFeatures::default(),
        timeout_secs: 30,
        block_network: true,
        provider: None,
    };

    let res = core.run_pipeline(req);
    assert!(res.error.is_none(), "pipeline error: {:?}\nlog: {}", res.error, res.log);
    // The analysis stage must have run and yielded a non-empty verdict.
    assert!(
        res.stages_run.iter().any(|s| s.starts_with("analysis::")),
        "stages_run: {:?}",
        res.stages_run
    );
    assert!(!res.report.verdict.is_empty(), "verdict should be set");
}

#[test]
fn missing_engines_are_soft_skipped_not_hard_errors() {
    // A pipeline may name engines a minimal build lacks; the orchestrator must
    // soft-skip them (logging a [skip]) rather than hard-erroring, so the run
    // still completes. We name a non-existent engine alongside the real
    // analysis stage and assert only the skip path is taken.
    let core = tmp_core();
    let target = fixture_path().to_string_lossy().into_owned();
    let case = core.open_case(CaseConfig { target_path: target, config: BTreeMap::new() });
    let pipeline = Pipeline {
        stages: vec![
            Stage { engine: "identify".into(), op: "scan".into(), params: BTreeMap::new() },
            Stage { engine: "does_not_exist".into(), op: "noop".into(), params: BTreeMap::new() },
            Stage { engine: "analysis".into(), op: "report".into(), params: BTreeMap::new() },
        ],
    };
    let req = RunRequest {
        case_id: case.id.clone(),
        pipeline: Some(pipeline),
        features: RunFeatures::default(),
        timeout_secs: 30,
        block_network: true,
        provider: None,
    };
    let res = core.run_pipeline(req);
    assert!(res.error.is_none(), "missing engine must soft-skip: {:?}\nlog: {}", res.error, res.log);
    assert!(res.log.contains("[skip] engine 'does_not_exist'"), "log: {}", res.log);
    assert!(
        res.stages_run.iter().any(|s| s.starts_with("analysis::")),
        "analysis stage after the skipped one must still run: {:?}",
        res.stages_run
    );
}
