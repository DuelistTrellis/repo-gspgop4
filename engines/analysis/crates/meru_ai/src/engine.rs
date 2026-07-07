//! Engine adapter: exposes the neuro-symbolic AI pipeline as a platform engine
//! (`ai`) so it appears in the GUI engine list and can be driven as a pipeline
//! stage (Singularity Sandbox v11, P0).
//!
//! Ops:
//! - `simplify`   — neuro-symbolic MBA simplification (param `expr`).
//! - `classify`   — handler classification (param `bytecode` = hex string).
//! - `detect_rings` — ring −2/−3 threat analysis (param `rdtsc` = comma list).
//!
//! The engine auto-detects a local llama.cpp server from `MERU_LLM_URL`
//! (default `http://127.0.0.1:8080`). When the server is unreachable it degrades
//! to a [`NullHypothesizer`]: the pipeline still runs (pure e-graph + verifier),
//! so including the `ai` stage is always safe.

use crate::hypothesizer::{Hypothesizer, NullHypothesizer};
use crate::llama_client::LlamaCppClient;
use crate::neuro_symbolic::NeuroSymbolic;
use crate::smt::SamplingVerifier;
use crate::threat_detect::{RingThreatDetector, ThreatLevel};
use crate::LlmHandlerClassifier;
use meru_abi::{ArtifactKind, EngineInfo, Ring, Stage};
use meru_core::engine::{Engine, StageCtx};
use std::sync::Arc;

/// Register the `ai` neuro-symbolic engine on a core.
pub fn register(core: &meru_core::Core) {
    core.register_engine(Arc::new(AiEngine::new()));
}

/// Resolve the configured LLM endpoint URL.
fn llm_url() -> String {
    std::env::var("MERU_LLM_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".to_string())
}

/// Build a hypothesizer: a live llama.cpp client if the server is reachable,
/// else a null backend (graceful degradation).
fn build_hypothesizer() -> Box<dyn Hypothesizer> {
    let client = LlamaCppClient::new(&llm_url());
    if client.is_available() {
        Box::new(client)
    } else {
        Box::new(NullHypothesizer)
    }
}

pub struct AiEngine {
    llm_available: bool,
}

impl AiEngine {
    pub fn new() -> Self {
        // Probe once at registration for the GUI availability flag; the actual
        // per-stage backend is rebuilt at run time so a server started later
        // is picked up.
        let available = LlamaCppClient::new(&llm_url()).is_available();
        AiEngine { llm_available: available }
    }

    fn run_simplify(&self, ctx: &mut StageCtx, stage: &Stage) -> Result<(), String> {
        let Some(expr) = stage.params.get("expr") else {
            ctx.log(Ring::User, "ai", "no 'expr' param; skipping (no-op)");
            return Ok(());
        };
        let ns = NeuroSymbolic::new(build_hypothesizer(), Box::new(SamplingVerifier::default()));
        let r = ns.simplify(expr);
        let m = ns.metrics();
        ctx.log(
            Ring::User,
            "ai",
            &format!(
                "neuro-symbolic simplify: {expr} -> {} (egraph={}, llm={}, accepted={})",
                r.expr, r.egraph_sufficient, r.llm_consulted, r.llm_accepted
            ),
        );
        ctx.case.config.insert("ai.result".into(), r.expr.clone());
        ctx.case
            .config
            .insert("ai.llm_accepted".into(), r.llm_accepted.to_string());

        let report = serde_json::json!({
            "input": expr,
            "output": r.expr,
            "egraph_sufficient": r.egraph_sufficient,
            "llm_consulted": r.llm_consulted,
            "llm_accepted": r.llm_accepted,
            "original_cost": r.original_cost,
            "simplified_cost": r.simplified_cost,
            "metrics": {
                "egraph_hits": m.egraph_hits,
                "llm_hypotheses": m.llm_hypotheses,
                "verifier_proved": m.verifier_proved,
                "verifier_disproved": m.verifier_disproved,
                "verifier_unknown": m.verifier_unknown,
            }
        })
        .to_string();
        if let Ok(a) = ctx.store.put_bytes(report.as_bytes(), ArtifactKind::Report, "ai", None, 0) {
            ctx.result.artifacts.push(a);
        }
        Ok(())
    }

    fn run_classify(&self, ctx: &mut StageCtx, stage: &Stage) -> Result<(), String> {
        let Some(hex) = stage.params.get("bytecode") else {
            ctx.log(Ring::User, "ai", "no 'bytecode' param; skipping (no-op)");
            return Ok(());
        };
        let bytes = decode_hex(hex).map_err(|e| format!("ai.classify: {e}"))?;
        let classifier = LlmHandlerClassifier::new(build_hypothesizer());
        let tag = classifier.classify(&bytes);
        ctx.log(
            Ring::User,
            "ai",
            &format!("handler classify -> {} ({:.2}, {})", tag.op, tag.confidence, tag.source),
        );
        ctx.case.config.insert("ai.handler_op".into(), tag.op.clone());
        Ok(())
    }

    fn run_detect_rings(&self, ctx: &mut StageCtx, stage: &Stage) -> Result<(), String> {
        let detector = RingThreatDetector::new();
        let samples: Vec<u64> = stage
            .params
            .get("rdtsc")
            .map(|s| s.split(',').filter_map(|x| x.trim().parse().ok()).collect())
            .unwrap_or_default();
        let mei_present = stage
            .params
            .get("mei_present")
            .map(|s| s == "true" || s == "1")
            .unwrap_or(false);
        let implant = stage
            .params
            .get("me_implant")
            .map(|s| s == "true" || s == "1")
            .unwrap_or(false);

        let report = detector.assess(&samples, mei_present, implant);
        ctx.log(
            Ring::Hypervisor,
            "ai",
            &format!(
                "ring -2/-3 analysis: overall={:?} (SMM={:?}, {} SMI spike(s); ME={:?})",
                report.overall(),
                report.smm_level,
                report.smi_spikes.len(),
                report.me_level,
            ),
        );
        ctx.case
            .config
            .insert("ai.ring_threat".into(), format!("{:?}", report.overall()));
        ctx.case
            .config
            .insert("ai.ring_smm".into(), format!("{:?}", report.smm_level));
        ctx.case
            .config
            .insert("ai.ring_me".into(), format!("{:?}", report.me_level));

        let json = serde_json::json!({
            "overall": format!("{:?}", report.overall()),
            "smm": {
                "level": format!("{:?}", report.smm_level),
                "smi_spikes": report.smi_spikes,
            },
            "me": { "level": format!("{:?}", report.me_level) },
            "ring_coverage": {
                "3": "execute", "0": "execute", "-1": "execute",
                "-2": "detect", "-3": "detect",
                "1": "n/a", "2": "n/a"
            }
        })
        .to_string();
        if let Ok(a) = ctx.store.put_bytes(json.as_bytes(), ArtifactKind::Report, "ai", None, 0) {
            ctx.result.artifacts.push(a);
        }
        Ok(())
    }
}

impl Default for AiEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine for AiEngine {
    fn name(&self) -> &str {
        "ai"
    }

    fn info(&self) -> EngineInfo {
        EngineInfo {
            name: "ai".into(),
            ring: Ring::User,
            capabilities: vec![
                "simplify".into(),
                "classify".into(),
                "detect_rings".into(),
            ],
            available: true,
            detail: if self.llm_available {
                "neuro-symbolic AI: local LLM + sampling/Z3 verifier (v11 P0)".into()
            } else {
                "neuro-symbolic AI: LLM offline, degrades to e-graph + verifier (v11 P0)".into()
            },
        }
    }

    fn run_stage(&self, ctx: &mut StageCtx, stage: &Stage) -> Result<(), String> {
        match stage.op.as_str() {
            "simplify" => self.run_simplify(ctx, stage),
            "classify" => self.run_classify(ctx, stage),
            "detect_rings" => self.run_detect_rings(ctx, stage),
            other => {
                ctx.log(Ring::User, "ai", &format!("unknown op '{other}'; skipping"));
                Ok(())
            }
        }
    }
}

/// Decode a hex string (with optional spaces) into bytes.
fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.len() % 2 != 0 {
        return Err("odd number of hex digits".into());
    }
    (0..cleaned.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

impl AiEngine {
    /// Convenience for callers that want the threat level directly.
    pub fn ring_threat_from_series(samples: &[u64]) -> ThreatLevel {
        RingThreatDetector::new().analyze_rdtsc_series(samples).0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_hex_ok() {
        assert_eq!(decode_hex("50 51 90").unwrap(), vec![0x50, 0x51, 0x90]);
        assert_eq!(decode_hex("deadbeef").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn decode_hex_rejects_odd() {
        assert!(decode_hex("abc").is_err());
    }

    #[test]
    fn engine_info_shape() {
        let e = AiEngine::new();
        let info = e.info();
        assert_eq!(info.name, "ai");
        assert!(info.available);
        assert!(info.capabilities.contains(&"simplify".to_string()));
    }
}
