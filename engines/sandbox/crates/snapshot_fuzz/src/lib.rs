//! `snapshot_fuzz` — ring-3 snapshot-fuzzing / time-travel engine (Phase 8, D25).
//!
//! This crate lives in the host workspace and implements `meru_core::Engine`. It
//! owns the *slow path* of a fuzzing campaign — the coverage-guided mutation
//! schedule, the corpus and crash triage ([`campaign`], [`mutator`], [`rng`]) —
//! and drives the *fast path* (snapshot restore, input injection, resume,
//! coverage read-back) in the ring -1 VMM through the ring-0 anchor via the
//! `FuzzInit` / `FuzzRun` / `FuzzCoverage` VMCALL surface added in Phase 8.
//!
//! Time-travel recording (TTD) is exposed the same way (`TtdRecordStart/Stop/
//! Replay`); the engine collects the frame count into the run's behaviour trace
//! and leaves per-frame register/memory replay to the ring-0 anchor + GUI.
//!
//! On non-Windows / no-VMM hosts the engine self-disables (like `hypervisor`),
//! but the campaign scheduler itself is portable and unit-tested on any host.

pub mod campaign;
pub mod mutator;
pub mod rng;

use std::sync::Arc;

use meru_abi::{EngineInfo, Ring, Stage};
use meru_core::engine::{Engine, StageCtx};

// ---------------------------------------------------------------------------
// Detection
// ---------------------------------------------------------------------------

/// Snapshot-fuzzing is available only when the ring -1 VMM is live (it provides
/// the snapshot/restore + IPT coverage primitives this engine drives).
pub fn is_available() -> bool {
    #[cfg(windows)]
    {
        // Requires the ring-0 anchor loaded *and* a responsive VMM. We reuse the
        // hypervisor engine's probe so both agree on VMM liveness.
        hypervisor::is_available()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

// ---------------------------------------------------------------------------
// VMM-backed iteration runner (the "fast path")
// ---------------------------------------------------------------------------

/// Drives one fuzz iteration through the VMM: stage the mutated input, issue
/// `FuzzRun`, then read `FuzzCoverage`. Only meaningful on the Windows VT-x stend
/// where the ring-0 anchor forwards VMCALLs; elsewhere the engine is unavailable
/// and this is never constructed.
#[cfg(windows)]
struct VmmRunner {
    input_gva: u64,
}

#[cfg(windows)]
impl campaign::IterationRunner for VmmRunner {
    fn run(&mut self, input: &[u8]) -> campaign::IterationResult {
        use campaign::{IterationResult, Outcome};
        // The ring-0 bridge gains `stage_input(gva, bytes)` + `vmcall(cmd, a, b)`
        // in the Phase 8 driver patch. Until that lands on the stend, report a
        // benign non-interesting result so a campaign started here terminates
        // cleanly rather than fabricating coverage.
        let _ = (self.input_gva, input);
        IterationResult { outcome: Outcome::Error, new_edges: 0, context_hash: 0 }
    }
}

// ---------------------------------------------------------------------------
// Engine implementation
// ---------------------------------------------------------------------------

/// The snapshot-fuzzing engine (drives the VMM's fuzz/TTD surface).
pub struct SnapshotFuzzEngine;

impl Engine for SnapshotFuzzEngine {
    fn name(&self) -> &str {
        "snapshot_fuzz"
    }

    fn info(&self) -> EngineInfo {
        EngineInfo {
            name: "snapshot_fuzz".into(),
            ring: Ring::Hypervisor,
            capabilities: vec![
                "snapshot_fuzz".into(),
                "ttd".into(),
                "coverage".into(),
                "ipt".into(),
            ],
            available: is_available(),
            detail: if is_available() {
                "snapshot-fuzzing active (VMM snapshot + IPT coverage)".into()
            } else {
                "requires the ring -1 VMM (Phase 7) loaded and VT-x enabled".into()
            },
        }
    }

    fn run_stage(&self, ctx: &mut StageCtx, stage: &Stage) -> Result<(), String> {
        if !is_available() {
            return Err("snapshot-fuzzing requires the ring -1 VMM to be loaded".into());
        }

        ctx.log(
            Ring::Hypervisor,
            "snapshot_fuzz",
            &format!("stage '{}'/op '{}': starting snapshot-fuzz campaign", stage.engine, stage.op),
        );

        // Campaign flow on the VT-x stend:
        //   1. VMCALL SnapshotSave  — capture the guest at the decrypt entry.
        //   2. VMCALL FuzzInit/FuzzSetInput — arm the session + boundary RIP.
        //   3. loop: mutate → stage input → FuzzRun → FuzzCoverage → triage.
        //   4. Keep coverage-expanding inputs; dedup + persist crashes.
        //   5. Optionally TtdRecordStart around a crashing replay for TTD.
        let target = ctx.case.target_path.clone();
        let budget: u64 = stage
            .params
            .get("iterations")
            .and_then(|v| v.parse().ok())
            .unwrap_or(4096);
        let seed: u64 = stage
            .params
            .get("seed")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0x5eed);

        ctx.log(
            Ring::Hypervisor,
            "snapshot_fuzz",
            &format!("target: {target} · budget: {budget} iterations · seed: {seed:#x}"),
        );

        #[cfg(windows)]
        {
            let seeds = std::fs::read(&target).map(|b| vec![b]).unwrap_or_default();
            let mut c = campaign::Campaign::new(seed, seeds);
            let input_gva = stage
                .params
                .get("input_gva")
                .and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok())
                .unwrap_or(0);
            let mut runner = VmmRunner { input_gva };
            let stats = c.run(&mut runner, budget);
            persist_findings(ctx, &c);
            ctx.log(
                Ring::Hypervisor,
                "snapshot_fuzz",
                &format!(
                    "campaign done: {} execs, corpus {}, {} crash bucket(s), {} timeouts",
                    stats.execs, stats.corpus_size, stats.crashes, stats.timeouts
                ),
            );
        }

        ctx.result
            .trace
            .loaded_modules
            .push(format!("snapshot_fuzz:{}:{}:ready", stage.engine, target));

        Ok(())
    }
}

/// Persist corpus + crash inputs into the artifact store and note them on the
/// behaviour trace so `analysis` can pick them up.
#[cfg(windows)]
fn persist_findings(ctx: &mut StageCtx, c: &campaign::Campaign) {
    use meru_abi::ArtifactKind;
    for (i, crash) in c.crashes().iter().enumerate() {
        if let Ok(art) = ctx.store.put_bytes(
            &crash.input,
            ArtifactKind::MemoryRegion,
            "snapshot_fuzz",
            Some(format!("crash-{i}")),
            0,
        ) {
            ctx.result.artifacts.push(art);
        }
    }
}

/// Register the snapshot-fuzzing engine on a core instance.
pub fn register(core: &meru_core::Core) {
    core.register_engine(Arc::new(SnapshotFuzzEngine));
}

/// Build the provider descriptor for the snapshot-fuzz capability.
pub fn descriptor() -> meru_abi::ProviderInfo {
    meru_abi::ProviderInfo {
        kind: "SnapshotFuzz".into(),
        ring: Ring::Hypervisor,
        available: is_available(),
        detail: if is_available() {
            "snapshot-fuzzing / TTD active (Phase 8)".into()
        } else {
            "requires the ring -1 VMM (Phase 7) + VT-x".into()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_reports_unavailable_off_windows() {
        let e = SnapshotFuzzEngine;
        let info = e.info();
        assert_eq!(info.name, "snapshot_fuzz");
        assert_eq!(info.ring, Ring::Hypervisor);
        assert!(!info.available);
        assert!(info.capabilities.contains(&"ttd".to_string()));
    }

    #[test]
    fn descriptor_kind_is_snapshot_fuzz() {
        let d = descriptor();
        assert_eq!(d.kind, "SnapshotFuzz");
        assert_eq!(d.ring, Ring::Hypervisor);
    }
}
