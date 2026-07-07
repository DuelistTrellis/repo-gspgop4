//! Engine adapter: exposes static CLR unwrap as the `clr_unwrap` engine
//! (op `unwrap`). It reads a managed PE (the `image` param, else the case
//! target), extracts every embedded/Costura-compressed assembly, stores each as
//! a `ManagedAssembly` artifact, and records counts on the case.

use crate::{extract_embedded_assemblies, uses_costura};
use meru_abi::{ArtifactKind, EngineInfo, Ring, Stage};
use meru_core::engine::{Engine, StageCtx};
use std::sync::Arc;

/// Register the static CLR-unwrap engine on a core (called by `meru_host`).
pub fn register(core: &meru_core::Core) {
    core.register_engine(Arc::new(ClrUnwrapEngine));
}

pub struct ClrUnwrapEngine;

impl Engine for ClrUnwrapEngine {
    fn name(&self) -> &str {
        "clr_unwrap"
    }

    fn info(&self) -> EngineInfo {
        EngineInfo {
            name: "clr_unwrap".into(),
            ring: Ring::User,
            capabilities: vec!["unwrap".into()],
            available: true,
            detail: "static extraction of Costura/embedded managed assemblies from a .NET PE (D1)"
                .into(),
        }
    }

    fn run_stage(&self, ctx: &mut StageCtx, stage: &Stage) -> Result<(), String> {
        let image_path = stage
            .params
            .get("image")
            .cloned()
            .unwrap_or_else(|| ctx.case.target_path.clone());
        let pe = std::fs::read(&image_path)
            .map_err(|e| format!("clr_unwrap: read image '{image_path}': {e}"))?;

        let costura = uses_costura(&pe);
        let extracted = extract_embedded_assemblies(&pe);
        ctx.log(
            Ring::User,
            "clr_unwrap",
            &format!(
                "static unwrap: {} embedded assembl{} ({} compressed), costura marker: {}",
                extracted.len(),
                if extracted.len() == 1 { "y" } else { "ies" },
                extracted.iter().filter(|e| e.compressed).count(),
                costura,
            ),
        );

        for (i, e) in extracted.iter().enumerate() {
            let label = format!(
                "embedded#{i} @0x{:x}{}",
                e.region_offset,
                if e.compressed { " (deflate)" } else { "" }
            );
            if let Ok(a) = ctx.store.put_bytes(
                &e.data,
                ArtifactKind::ManagedAssembly,
                "clr_unwrap",
                Some(label),
                0,
            ) {
                ctx.result.artifacts.push(a);
            }
        }
        ctx.case
            .config
            .insert("clr_unwrap.embedded".into(), extracted.len().to_string());
        ctx.case
            .config
            .insert("clr_unwrap.costura".into(), costura.to_string());
        Ok(())
    }
}
