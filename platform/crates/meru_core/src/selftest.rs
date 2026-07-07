//! Target self-test: run every registered *static* analysis engine against one
//! loaded target and report a per-module PASS / SKIP / FAIL verdict.
//!
//! This backs the GUI "Test" button (and `meru_selftest_target_json` in the
//! host): the user picks the assembly they want to inspect and every module is
//! exercised *on that file*, writing a structured log. It deliberately never
//! *launches* the sample — execution/sandbox/hardware engines (`process`,
//! `windows_sandbox`, `hypervisor`, `cape`, …) are reported as SKIP with the
//! reason, because a diagnostic must not run untrusted code.

use crate::Core;
use meru_abi::{CaseConfig, Pipeline, Ring, RunRequest, Stage};
use serde::Serialize;
use std::collections::BTreeMap;
use std::time::Instant;

/// One module's outcome in a target self-test.
#[derive(Debug, Clone, Serialize)]
pub struct ModuleResult {
    pub engine: String,
    pub ring: Ring,
    pub op: String,
    pub available: bool,
    /// `"pass"`, `"skip"` or `"fail"`.
    pub status: String,
    pub detail: String,
    pub elapsed_ms: u64,
    pub artifacts: usize,
    pub log_tail: String,
}

/// Aggregate result of a whole target self-test.
#[derive(Debug, Clone, Serialize)]
pub struct TargetSelftest {
    pub target: String,
    pub pass: usize,
    pub skip: usize,
    pub fail: usize,
    pub modules: Vec<ModuleResult>,
}

/// Engines that *execute* the sample or require external hardware / network /
/// sandbox plumbing. A module self-test must never launch the target, so these
/// are always reported as SKIP (with the engine's own `detail` as the reason).
fn is_execution_engine(name: &str) -> bool {
    matches!(
        name,
        "process"
            | "windows_sandbox"
            | "sandboxie"
            | "kernel_monitor"
            | "hypervisor"
            | "snapshot_fuzz"
            | "cape"
            | "anyrun"
            // Runtime-attach agent: needs a live process (PID) to profile, so it
            // cannot run in a static file self-test — report SKIP, not FAIL.
            | "dotnet_agent"
    )
}

/// The representative op + params to exercise a static engine with. Falls back
/// to the engine's first advertised capability (or `scan`).
fn representative_stage(name: &str, capabilities: &[String]) -> (String, BTreeMap<String, String>) {
    let mut params = BTreeMap::new();
    let op = match name {
        "identify" => "scan",
        "triage" => "scan",
        "analysis" => "report",
        "provenance" => "unwrap",
        "clr_unwrap" => "unwrap",
        "dotnet_agent" => "capture",
        "emulation" => "il_emu",
        "mba" => {
            // The MBA engine has no file target; feed it a canonical obfuscated
            // expression so the module is genuinely exercised.
            params.insert("expr".to_string(), "(+ (^ x y) (* 2 (& x y)))".to_string());
            "simplify"
        }
        _ => capabilities.first().map(String::as_str).unwrap_or("scan"),
    };
    (op.to_string(), params)
}

/// Keep only the last `n` non-empty lines of `log`, so the GUI table stays
/// readable while still showing what the module actually did.
fn tail(log: &str, n: usize) -> String {
    let lines: Vec<&str> = log.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = lines.len().saturating_sub(n);
    lines[start..].join("\n")
}

impl Core {
    /// Run every registered module against `target` and return per-module
    /// PASS / SKIP / FAIL. Deterministic and side-effect free beyond the
    /// artifact store: opens a fresh case per module so results never bleed.
    pub fn target_selftest(&self, target: &str) -> TargetSelftest {
        let mut modules = Vec::new();
        for info in self.engines() {
            let (op, params) = representative_stage(&info.name, &info.capabilities);

            // Execution / sandbox / hardware engines: never launch the sample.
            if is_execution_engine(&info.name) {
                modules.push(ModuleResult {
                    engine: info.name.clone(),
                    ring: info.ring,
                    op,
                    available: info.available,
                    status: "skip".into(),
                    detail: format!(
                        "execution/sandbox engine — not launched during module self-test ({})",
                        info.detail
                    ),
                    elapsed_ms: 0,
                    artifacts: 0,
                    log_tail: String::new(),
                });
                continue;
            }

            // Unavailable static engines: skip with the engine's own reason.
            if !info.available {
                modules.push(ModuleResult {
                    engine: info.name.clone(),
                    ring: info.ring,
                    op,
                    available: false,
                    status: "skip".into(),
                    detail: info.detail.clone(),
                    elapsed_ms: 0,
                    artifacts: 0,
                    log_tail: String::new(),
                });
                continue;
            }

            let case = self.open_case(CaseConfig {
                target_path: target.to_string(),
                config: BTreeMap::new(),
            });
            let pipeline = Pipeline {
                stages: vec![Stage { engine: info.name.clone(), op: op.clone(), params }],
            };
            let req = RunRequest {
                case_id: case.id,
                pipeline: Some(pipeline),
                block_network: true,
                timeout_secs: 30,
                ..Default::default()
            };
            let start = Instant::now();
            let res = self.run_pipeline(req);
            let elapsed_ms = start.elapsed().as_millis() as u64;

            let (status, detail) = match &res.error {
                Some(e) => ("fail", e.clone()),
                None => ("pass", format!("verdict: {}", res.report.verdict)),
            };
            modules.push(ModuleResult {
                engine: info.name.clone(),
                ring: info.ring,
                op,
                available: true,
                status: status.into(),
                detail,
                elapsed_ms,
                artifacts: res.artifacts.len(),
                log_tail: tail(&res.log, 6),
            });
        }

        let pass = modules.iter().filter(|m| m.status == "pass").count();
        let skip = modules.iter().filter(|m| m.status == "skip").count();
        let fail = modules.iter().filter(|m| m.status == "fail").count();
        TargetSelftest { target: target.to_string(), pass, skip, fail, modules }
    }
}

#[cfg(test)]
mod tests {
    use crate::Core;

    fn tmp_core() -> Core {
        use std::time::{SystemTime, UNIX_EPOCH};
        let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        Core::new(std::env::temp_dir().join(format!("meru-selftest-{}-{}", std::process::id(), n)))
    }

    #[test]
    fn builtin_modules_pass_on_self() {
        // Point the self-test at this test binary (a real PE/ELF on disk).
        let core = tmp_core();
        let target = std::env::current_exe().unwrap();
        let r = core.target_selftest(target.to_str().unwrap());
        // The three always-present builtins must all be exercised.
        for name in ["identify", "analysis"] {
            let m = r.modules.iter().find(|m| m.engine == name).unwrap();
            assert_eq!(m.status, "pass", "{name} should pass: {}", m.detail);
        }
        // `process` is an execution engine → always skipped (never launches it).
        let proc = r.modules.iter().find(|m| m.engine == "process").unwrap();
        assert_eq!(proc.status, "skip");
        assert!(r.fail == 0, "no module should fail on a valid PE: {r:?}");
        assert!(r.pass >= 2);
    }

    #[test]
    fn counts_are_consistent() {
        let core = tmp_core();
        let target = std::env::current_exe().unwrap();
        let r = core.target_selftest(target.to_str().unwrap());
        assert_eq!(r.pass + r.skip + r.fail, r.modules.len());
    }
}
