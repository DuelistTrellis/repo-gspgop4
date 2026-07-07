//! Engine adapter: exposes the MBA e-graph simplifier as a first-class platform
//! engine (`mba`) so it shows up in the GUI engine list and can be driven as a
//! pipeline stage (Masterplan v6.0, phase D2 / Innovation I).
//!
//! Stage op `simplify` reads the expression from the stage param `expr` (an
//! S-expression, see [`crate`] docs), simplifies it via equality saturation, and
//! records the canonical form + AST reduction on the run log and as a `Report`
//! artifact. When no `expr` is supplied it degrades to a no-op with a note, so
//! it is always safe to include in a pipeline.

use crate::simplify;
use meru_abi::{ArtifactKind, EngineInfo, Ring, Stage};
use meru_core::engine::{Engine, StageCtx};
use std::sync::Arc;

/// Register the `mba` deobfuscation engine on a core.
pub fn register(core: &meru_core::Core) {
    core.register_engine(Arc::new(MbaEngine));
}

pub struct MbaEngine;

impl Engine for MbaEngine {
    fn name(&self) -> &str {
        "mba"
    }

    fn info(&self) -> EngineInfo {
        EngineInfo {
            name: "mba".into(),
            ring: Ring::User,
            capabilities: vec!["simplify".into()],
            available: true,
            detail: "MBA deobfuscation via e-graphs / equality saturation (D2, Innovation I)".into(),
        }
    }

    fn run_stage(&self, ctx: &mut StageCtx, stage: &Stage) -> Result<(), String> {
        let Some(expr) = stage.params.get("expr") else {
            ctx.log(Ring::User, "mba", "no 'expr' param supplied; skipping (no-op)");
            return Ok(());
        };
        let s = simplify(expr).map_err(|e| format!("mba.simplify: {e}"))?;
        ctx.log(
            Ring::User,
            "mba",
            &format!(
                "simplify: {expr}  ->  {}  ({} -> {} nodes, -{:.1}%)",
                s.expr,
                s.original_cost,
                s.simplified_cost,
                s.reduction() * 100.0
            ),
        );
        ctx.case.config.insert("mba.result".into(), s.expr.clone());
        ctx.case
            .config
            .insert("mba.reduction".into(), format!("{:.4}", s.reduction()));

        let report = serde_json::json!({
            "input": expr,
            "simplified": s.expr,
            "original_cost": s.original_cost,
            "simplified_cost": s.simplified_cost,
            "reduction": s.reduction(),
        })
        .to_string();
        if let Ok(a) =
            ctx.store
                .put_bytes(report.as_bytes(), ArtifactKind::Report, "mba", None, 0)
        {
            ctx.result.artifacts.push(a);
        }
        Ok(())
    }
}
