//! `analysis_core` — the Phase 4 analytics/reporting engine (plan §9.2 Ф4).
//!
//! It replaces the Phase 0 `analysis` stub with a real, three-pronged pass over
//! the case and its behaviour trace, folded into one verdict:
//!
//!   1. **YARA-X** — the target file plus every captured artifact is scanned
//!      with the bundled defensive rule set (and any `MERU_YARA_RULES` file).
//!   2. **Sigma-style** — a pragmatic subset of the Sigma detection model is
//!      matched against the [`BehaviorTrace`](meru_abi::BehaviorTrace).
//!   3. **ATT&CK** — matched Sigma rules carry technique ids, aggregated
//!      (deduped) onto the report.
//!
//! The three feed a weighted score and a tiered verdict, and a machine-readable
//! `report.json` is written into the artifact store as an `ArtifactKind::Report`.

use meru_abi::{ArtifactKind, BehaviorTrace, EngineInfo, Ring, Stage};
use meru_core::engine::{Engine, StageCtx};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::sync::Arc;

// Masterplan v8.0: agnostic VM-dispatcher detection by CFG star topology.
pub mod vmdetect;
// Masterplan v8.0 §4.2 + v7.0: behavioural-anomaly heuristic (deep-dive trigger).
pub mod anomaly;
// Masterplan v8.0 Part 1 §2 / D2: rule-based VM handler → semantic-op lifter.
pub mod lifter;
// Masterplan v8.0 Phase D1: cross-framework runtime detection by markers.
pub mod framework;
// Masterplan v7.0 §5.2: coreclr signature-scan offset adaptation.
pub mod sigscan;
// Masterplan v7.0 Part 3: protector-family classifier (target matrix).
pub mod protector;
// Masterplan v7.0 Part 1.2: managed→native codegen recovery routing.
pub mod nativegen;
// Masterplan v8.0 Part 3 (D2): VTIL IR + semantics-preserving super-optimiser.
pub mod vtil;

const BUNDLED_YARA: &str = include_str!("../rules/bundled.yar");
const BUNDLED_SIGMA: &str = include_str!("../rules/bundled_sigma.yml");

/// Register the Phase 4 analytics engine (overrides the Phase 0 `analysis` stub).
pub fn register(core: &meru_core::Core) {
    core.register_engine(Arc::new(AnalysisEngine));
}

// ---------------------------------------------------------------------------
// Sigma-style rule model (a documented subset — see rules/bundled_sigma.yml).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct SigmaRule {
    pub title: String,
    #[serde(default)]
    pub id: String,
    #[serde(default = "default_level")]
    pub level: String,
    #[serde(default)]
    pub attack: Vec<String>,
    pub detection: Detection,
}

fn default_level() -> String {
    "medium".into()
}

#[derive(Debug, Clone, Deserialize)]
pub struct Detection {
    /// named selections: name -> (field -> needles)
    #[serde(flatten)]
    pub selections: std::collections::BTreeMap<String, Selection>,
    pub condition: String,
}

/// A selection is either a map of field->needles, or (for `condition`) the
/// string key that names the boolean expression. `serde(flatten)` above folds
/// the `condition` key out first, so everything left is a real selection.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum Selection {
    Fields(std::collections::BTreeMap<String, Vec<String>>),
    /// tolerated but unused shape (keeps deserialization total).
    Other(serde_yaml::Value),
}

impl SigmaRule {
    /// The numeric severity weight of this rule's level.
    pub fn weight(&self) -> f32 {
        match self.level.to_ascii_lowercase().as_str() {
            "critical" => 6.0,
            "high" => 4.0,
            "medium" => 2.0,
            "low" => 1.0,
            _ => 2.0,
        }
    }
}

/// Parse the bundled (or a user-supplied) Sigma-style YAML rule list.
pub fn parse_sigma(yaml: &str) -> Result<Vec<SigmaRule>, String> {
    serde_yaml::from_str::<Vec<SigmaRule>>(yaml).map_err(|e| format!("sigma parse: {e}"))
}

/// Map a Sigma field name onto the concrete `BehaviorTrace` vector it targets.
fn field_values<'a>(trace: &'a BehaviorTrace, field: &str) -> &'a [String] {
    match field.to_ascii_lowercase().as_str() {
        "process" | "image" | "commandline" | "parentimage" => &trace.processes_spawned,
        "file" | "targetfilename" => &trace.files_written,
        "registry" | "targetobject" => &trace.registry_keys,
        "network" | "destination" | "destinationip" | "destinationhostname" => &trace.network_endpoints,
        "module" | "imageloaded" => &trace.loaded_modules,
        "api" | "apicall" => &trace.api_calls,
        "syscall" => &trace.syscalls,
        "yara" => &trace.yara_hits,
        _ => &[],
    }
}

/// A selection matches when every field it lists finds at least one of its
/// (case-insensitive substring) needles somewhere in the mapped trace field.
fn selection_matches(sel: &Selection, trace: &BehaviorTrace) -> bool {
    let Selection::Fields(fields) = sel else { return false };
    if fields.is_empty() {
        return false;
    }
    fields.iter().all(|(field, needles)| {
        let values = field_values(trace, field);
        needles.iter().any(|needle| {
            let n = needle.to_ascii_lowercase();
            values.iter().any(|v| v.to_ascii_lowercase().contains(&n))
        })
    })
}

/// Evaluate a rule's `condition` over its selections. Supports the subset:
/// selection names, `and`, `or`, `all of them`, `any of them`, `1 of them`.
pub fn evaluate(rule: &SigmaRule, trace: &BehaviorTrace) -> bool {
    let matched: std::collections::BTreeMap<&str, bool> = rule
        .detection
        .selections
        .iter()
        .map(|(name, sel)| (name.as_str(), selection_matches(sel, trace)))
        .collect();

    let cond = rule.detection.condition.trim().to_ascii_lowercase();
    match cond.as_str() {
        "all of them" => !matched.is_empty() && matched.values().all(|&b| b),
        "any of them" | "1 of them" => matched.values().any(|&b| b),
        _ => eval_bool_expr(&cond, &matched),
    }
}

/// Minimal boolean evaluator: OR of AND-groups over selection names, where an
/// unknown token evaluates to `false` (fail-safe).
fn eval_bool_expr(expr: &str, matched: &std::collections::BTreeMap<&str, bool>) -> bool {
    expr.split(" or ").any(|or_group| {
        let group = or_group.trim();
        if group.is_empty() {
            return false;
        }
        group
            .split(" and ")
            .all(|tok| matched.get(tok.trim()).copied().unwrap_or(false))
    })
}

// ---------------------------------------------------------------------------
// Verdict tiers.
// ---------------------------------------------------------------------------

/// Fold a numeric score into a human verdict tier.
pub fn verdict_for(score: f32, signals: usize) -> String {
    if score <= 0.0 && signals == 0 {
        "clean/no-observed-behavior".into()
    } else if score < 4.0 {
        "suspicious (low confidence)".into()
    } else if score < 10.0 {
        "suspicious".into()
    } else {
        "malicious".into()
    }
}

// ---------------------------------------------------------------------------
// YARA-X.
// ---------------------------------------------------------------------------

/// Compile the bundled rules plus, if present, the `MERU_YARA_RULES` file.
fn compile_yara() -> Result<yara_x::Rules, String> {
    let mut compiler = yara_x::Compiler::new();
    compiler
        .add_source(BUNDLED_YARA)
        .map_err(|e| format!("yara compile (bundled): {e}"))?;
    if let Some(path) = std::env::var_os("MERU_YARA_RULES") {
        if let Ok(extra) = std::fs::read_to_string(&path) {
            compiler
                .add_source(extra.as_str())
                .map_err(|e| format!("yara compile (MERU_YARA_RULES): {e}"))?;
        }
    }
    Ok(compiler.build())
}

/// Scan `bytes` and return the identifiers of the matching rules.
fn yara_scan(rules: &yara_x::Rules, bytes: &[u8]) -> Vec<String> {
    let mut scanner = yara_x::Scanner::new(rules);
    match scanner.scan(bytes) {
        Ok(res) => res
            .matching_rules()
            .map(|r| r.identifier().to_string())
            .collect(),
        Err(_) => Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Engine.
// ---------------------------------------------------------------------------

pub struct AnalysisEngine;

impl Engine for AnalysisEngine {
    fn name(&self) -> &str {
        "analysis"
    }

    fn info(&self) -> EngineInfo {
        // available unless the bundled rules somehow fail to compile.
        let ok = compile_yara().is_ok() && parse_sigma(BUNDLED_SIGMA).is_ok();
        EngineInfo {
            name: "analysis".into(),
            ring: Ring::User,
            capabilities: vec!["report".into(), "yara".into(), "sigma".into(), "attack".into()],
            available: ok,
            detail: "YARA-X + Sigma-style behaviour rules + ATT&CK mapping (Phase 4)".into(),
        }
    }

    fn run_stage(&self, ctx: &mut StageCtx, _stage: &Stage) -> Result<(), String> {
        // --- 1) YARA-X over the target + every captured artifact. ---------
        let rules = compile_yara()?;
        let mut yara_hits: BTreeSet<String> = BTreeSet::new();

        if let Ok(bytes) = std::fs::read(&ctx.case.target_path) {
            for id in yara_scan(&rules, &bytes) {
                yara_hits.insert(format!("{id} (target)"));
            }
        }
        // clone the paths first to avoid borrowing `ctx.result` while scanning.
        let artifact_paths: Vec<(String, String)> = ctx
            .result
            .artifacts
            .iter()
            .map(|a| (a.path.clone(), a.module.clone().unwrap_or_else(|| a.path.clone())))
            .collect();
        for (path, label) in artifact_paths {
            if let Ok(bytes) = std::fs::read(&path) {
                for id in yara_scan(&rules, &bytes) {
                    yara_hits.insert(format!("{id} ({label})"));
                }
            }
        }
        // fold YARA hits into the trace so Sigma `yara:` selections can see them.
        for h in &yara_hits {
            ctx.result.trace.yara_hits.push(h.clone());
        }

        // --- 2) Sigma-style behaviour matching. ---------------------------
        let sigma_rules = parse_sigma(BUNDLED_SIGMA)?;
        let mut sigma_hits: Vec<String> = Vec::new();
        let mut attack: BTreeSet<String> = BTreeSet::new();
        let mut sigma_weight = 0.0f32;
        for rule in &sigma_rules {
            if evaluate(rule, &ctx.result.trace) {
                sigma_hits.push(format!("{} [{}]", rule.title, rule.level));
                sigma_weight += rule.weight();
                for t in &rule.attack {
                    attack.insert(t.clone());
                }
            }
        }

        // --- 3) Score + verdict. ------------------------------------------
        let t = &ctx.result.trace;
        let signals = t.files_written.len()
            + t.registry_keys.len()
            + t.network_endpoints.len()
            + t.processes_spawned.len()
            + t.loaded_modules.len()
            + t.api_calls.len();
        let score = yara_hits.len() as f32 * 2.0 + sigma_weight + signals as f32 * 0.5;
        let verdict = verdict_for(score, signals);

        let report = &mut ctx.result.report;
        report.verdict = verdict.clone();
        report.score = score;
        report.yara_hits = yara_hits.iter().cloned().collect();
        report.sigma_hits = sigma_hits.clone();
        report.attack_techniques = attack.iter().cloned().collect();
        ctx.case.report = report.clone();

        // --- 4) Machine-readable report artifact. -------------------------
        if let Ok(json) = serde_json::to_vec_pretty(&ctx.result.report) {
            if let Ok(a) = ctx.store.put_bytes(&json, ArtifactKind::Report, "analysis", None, 0) {
                ctx.result.artifacts.push(a);
            }
        }

        ctx.log(
            Ring::User,
            "analysis",
            &format!(
                "verdict: {verdict} (score {score:.1}); yara={} sigma={} attack={}",
                yara_hits.len(),
                sigma_hits.len(),
                attack.len()
            ),
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trace_with(processes: &[&str], registry: &[&str], files: &[&str]) -> BehaviorTrace {
        BehaviorTrace {
            processes_spawned: processes.iter().map(|s| s.to_string()).collect(),
            registry_keys: registry.iter().map(|s| s.to_string()).collect(),
            files_written: files.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn bundled_sigma_parses() {
        let rules = parse_sigma(BUNDLED_SIGMA).unwrap();
        assert!(rules.len() >= 8, "expected the full bundled set, got {}", rules.len());
        assert!(rules.iter().any(|r| r.id == "proc-shell-exec"));
    }

    #[test]
    fn bundled_yara_compiles_and_matches_dotnet() {
        let rules = compile_yara().unwrap();
        // MZ header + BSJB CLR metadata marker -> dotnet_managed_assembly.
        let mut bytes = vec![0x4D, 0x5A];
        bytes.extend_from_slice(&[0u8; 64]);
        bytes.extend_from_slice(b"BSJB");
        let hits = yara_scan(&rules, &bytes);
        assert!(hits.contains(&"dotnet_managed_assembly".to_string()), "hits={hits:?}");
    }

    #[test]
    fn shell_exec_rule_fires_and_maps_attack() {
        let rules = parse_sigma(BUNDLED_SIGMA).unwrap();
        let rule = rules.iter().find(|r| r.id == "proc-shell-exec").unwrap();
        let trace = trace_with(&["C:\\Windows\\System32\\cmd.exe /c whoami"], &[], &[]);
        assert!(evaluate(rule, &trace));
        assert_eq!(rule.attack, vec!["T1059".to_string()]);
    }

    #[test]
    fn two_field_condition_requires_both_selections() {
        let rules = parse_sigma(BUNDLED_SIGMA).unwrap();
        let rule = rules.iter().find(|r| r.id == "file-drop-autostart").unwrap();
        // path selection true, but ext selection false -> `selection and ext` fails.
        let only_path = trace_with(&[], &[], &["C:\\Users\\x\\AppData\\Roaming\\note.txt"]);
        assert!(!evaluate(rule, &only_path));
        // both true -> fires.
        let both = trace_with(&[], &[], &["C:\\Users\\x\\AppData\\Roaming\\evil.exe"]);
        assert!(evaluate(rule, &both));
    }

    #[test]
    fn clean_trace_yields_no_sigma_hits() {
        let rules = parse_sigma(BUNDLED_SIGMA).unwrap();
        let trace = trace_with(&["notepad.exe"], &[], &["C:\\Users\\x\\Documents\\a.docx"]);
        assert!(rules.iter().all(|r| !evaluate(r, &trace)));
    }

    #[test]
    fn verdict_tiers() {
        assert_eq!(verdict_for(0.0, 0), "clean/no-observed-behavior");
        assert_eq!(verdict_for(2.0, 3), "suspicious (low confidence)");
        assert_eq!(verdict_for(6.0, 3), "suspicious");
        assert_eq!(verdict_for(12.0, 3), "malicious");
    }

    #[test]
    fn or_condition_evaluator() {
        let matched: std::collections::BTreeMap<&str, bool> =
            [("a", false), ("b", true)].into_iter().collect();
        assert!(eval_bool_expr("a or b", &matched));
        assert!(!eval_bool_expr("a and b", &matched));
        assert!(!eval_bool_expr("unknown", &matched));
    }
}
