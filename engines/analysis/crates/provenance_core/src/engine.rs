//! Engine adapter: exposes the recursive provenance loop as the `provenance`
//! engine (op `unwrap`) so the GUI/CLI can peel a target to a fixpoint.
//!
//! It reads the seed (an artifact path via the `seed` param, else the case
//! target), runs [`run_provenance_loop`](crate::run_provenance_loop) with the
//! [`SignatureUnwrapper`](crate::SignatureUnwrapper), stores every discovered
//! layer into the artifact store, writes the tree + telemetry as a `Report`
//! artifact, and mirrors an ASCII tree to the run log.
//!
//! Budgets are overridable per-stage via params `max_depth`, `max_nodes`,
//! `max_millis`.

use crate::{run_provenance_loop, Budget, ProvNode, SignatureUnwrapper};
use meru_abi::{ArtifactKind, EngineInfo, Ring, Stage};
use meru_core::engine::{Engine, StageCtx};
use std::sync::Arc;

/// Register the `provenance` orchestrator engine on a core.
pub fn register(core: &meru_core::Core) {
    core.register_engine(Arc::new(ProvenanceEngine));
}

pub struct ProvenanceEngine;

impl ProvenanceEngine {
    fn budget(stage: &Stage) -> Budget {
        let d = Budget::default();
        let get = |k: &str, dflt: u64| -> u64 {
            stage.params.get(k).and_then(|v| v.parse().ok()).unwrap_or(dflt)
        };
        Budget {
            max_depth: get("max_depth", d.max_depth as u64) as usize,
            max_nodes: get("max_nodes", d.max_nodes as u64) as usize,
            max_millis: get("max_millis", d.max_millis),
        }
    }
}

impl Engine for ProvenanceEngine {
    fn name(&self) -> &str {
        "provenance"
    }

    fn info(&self) -> EngineInfo {
        EngineInfo {
            name: "provenance".into(),
            ring: Ring::User,
            capabilities: vec!["unwrap".into()],
            available: true,
            detail: "recursive provenance loop: peel nested layers to a fixpoint under budgets (D3)".into(),
        }
    }

    fn run_stage(&self, ctx: &mut StageCtx, stage: &Stage) -> Result<(), String> {
        // Resolve the seed: explicit `seed` path param, else the case target.
        let seed_path = stage
            .params
            .get("seed")
            .cloned()
            .unwrap_or_else(|| ctx.case.target_path.clone());
        let seed = std::fs::read(&seed_path)
            .map_err(|e| format!("provenance: read seed '{seed_path}': {e}"))?;

        let budget = Self::budget(stage);
        let report = run_provenance_loop(
            ArtifactKind::File,
            &seed_path,
            &seed,
            &SignatureUnwrapper,
            budget,
        );

        ctx.log(
            Ring::User,
            "provenance",
            &format!(
                "recursive unwrap: {} layer(s), max depth {}, {} dedup, stop={:?}, {} ms\n{}",
                report.nodes.len(),
                report.max_depth,
                report.dedup_hits,
                report.stop_reason,
                report.elapsed_millis,
                report.ascii_tree()
            ),
        );

        // Persist each discovered layer (skip the seed itself, id 0) so
        // downstream engines can pick them up.
        for n in report.nodes.iter().filter(|n| n.id != 0) {
            if let Some(bytes) = layer_bytes(&seed, &report.nodes, n) {
                if let Ok(a) = ctx.store.put_bytes(
                    &bytes,
                    n.kind,
                    "provenance",
                    Some(n.label.clone()),
                    0,
                ) {
                    ctx.result.artifacts.push(a);
                }
            }
        }

        // Store the tree + telemetry as a machine-readable report.
        if let Ok(a) = ctx.store.put_bytes(
            report.to_json().as_bytes(),
            ArtifactKind::Report,
            "provenance",
            None,
            0,
        ) {
            ctx.result.artifacts.push(a);
        }
        ctx.case
            .config
            .insert("provenance.layers".into(), report.nodes.len().to_string());
        ctx.case
            .config
            .insert("provenance.max_depth".into(), report.max_depth.to_string());
        Ok(())
    }
}

/// Reconstruct a layer's bytes by re-walking the signature slices from the seed
/// down the parent chain. Cheap and avoids retaining every layer's bytes in the
/// report (which is meant to stay small/serialisable).
fn layer_bytes(seed: &[u8], nodes: &[ProvNode], target: &ProvNode) -> Option<Vec<u8>> {
    // Build the parent chain seed→…→target.
    let mut chain = vec![target.id];
    let mut cur = target;
    while let Some(p) = cur.parent {
        chain.push(p);
        cur = nodes.iter().find(|n| n.id == p)?;
    }
    chain.reverse();

    let mut data = seed.to_vec();
    // walk from seed to target, re-applying the one offset each label encodes.
    for win in chain.windows(2) {
        let child = nodes.iter().find(|n| n.id == win[1])?;
        let off = parse_offset(&child.label)?;
        if off > data.len() {
            return None;
        }
        data = data[off..].to_vec();
    }
    Some(data)
}

/// Parse the trailing `@0x<hex>` offset a `SignatureUnwrapper` label carries.
fn parse_offset(label: &str) -> Option<usize> {
    let at = label.rfind("@0x")?;
    usize::from_str_radix(&label[at + 3..], 16).ok()
}
