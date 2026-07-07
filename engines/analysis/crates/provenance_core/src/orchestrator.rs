//! D3 — autonomous pipeline brain (Masterplan v8.0 Part 3, phase D3).
//!
//! The masterplan replaces manual strategy selection with a graph-based
//! orchestrator: it observes *facts* about the current artifact and derives the
//! ordered sequence of recovery steps, recursing when a sample stacks multiple
//! protectors (matryoshka). Example from the plan:
//!
//! > `Native dump Ring-1 → extract inner PE → detect .NET runtime →
//! >  attach CLR profiler → dump hidden IL → ECMA-335 repair`
//!
//! This module is a *host-testable* model of that decision graph. It takes no
//! samples and runs nothing; given [`ArtifactFacts`] it returns a deterministic
//! [`Plan`] of [`Step`]s. The live phases behind each step (Ring-1 dump, CLR
//! profiler, …) are hardware/runtime paths documented elsewhere.

use serde::Serialize;

/// What the earlier phases (D0 dump, classifier, framework/native detect) have
/// established about the artifact under consideration.
#[derive(Debug, Clone, Copy, Default)]
pub struct ArtifactFacts {
    /// A native packer/overlay is present (needs a Ring-1 unpack dump first).
    pub packed_native: bool,
    /// A managed/native image is embedded at a non-zero offset (matryoshka).
    pub embedded_pe: bool,
    /// The image is a .NET assembly (CLR pipeline applies).
    pub is_dotnet: bool,
    /// At least one method body is a NecroBit stub (hidden IL to recover).
    pub has_stripped_il: bool,
    /// A VM dispatcher (star-topology CFG) was located → devirtualise.
    pub has_vm_dispatcher: bool,
    /// Number of protector families detected (>1 ⇒ stacked layers to recurse).
    pub protector_layers: usize,
}

/// One concrete action the orchestrator schedules, tagged with its pipeline
/// phase. Order in a [`Plan`] is the execution order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    /// D0 — Ring-1 agnostic memory dump at the write→execute phase transition.
    NativeUnpackDump,
    /// D0/D3 — carve an embedded image out of the parent blob.
    ExtractInnerPe,
    /// D1 — identify the runtime (.NET / Native AOT / IL2CPP / Go / Delphi).
    DetectRuntime,
    /// D1 — attach the CLR profiler bridge (NrsAgent) to a managed target.
    AttachClrProfiler,
    /// D1 — capture hidden IL bodies stripped by NecroBit.
    DumpHiddenIl,
    /// D1 — validate/repair ECMA-335 metadata (AARE) after dumping.
    RepairMetadata,
    /// D2 — lift a located VM dispatcher's handlers to VTIL and devirtualise.
    DevirtualizeVm,
    /// D2 — collapse MBA expressions via the e-graph super-optimiser.
    SimplifyMba,
    /// D3 — feed a newly produced layer back through the loop (recursion).
    RecursePeel,
    /// D4 — hand the reconstructed project to the interactive dashboard.
    Present,
}

/// An ordered recovery strategy plus the phases it touches.
#[derive(Debug, Clone, Serialize)]
pub struct Plan {
    pub steps: Vec<Step>,
}

impl Plan {
    pub fn contains(&self, s: Step) -> bool {
        self.steps.contains(&s)
    }
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".into())
    }
}

/// Derive the ordered recovery plan from observed facts. Deterministic and
/// side-effect free: the same facts always yield the same plan. The ordering
/// encodes the phase graph D0 → D1 → D2 → D3 → D4; a step is emitted only when
/// its precondition holds, so a plain managed assembly gets a short plan while a
/// matryoshka sample gets the full pipeline including a recursion step.
pub fn plan(facts: &ArtifactFacts) -> Plan {
    let mut steps = Vec::new();

    // D0 — get real bytes out of any native packer / overlay first.
    if facts.packed_native {
        steps.push(Step::NativeUnpackDump);
    }
    if facts.embedded_pe {
        steps.push(Step::ExtractInnerPe);
    }

    // D1 — runtime reconstruction. Always identify the runtime once we have a
    // clean image; the managed-specific steps follow only for .NET.
    steps.push(Step::DetectRuntime);
    if facts.is_dotnet {
        steps.push(Step::AttachClrProfiler);
        if facts.has_stripped_il {
            steps.push(Step::DumpHiddenIl);
        }
        steps.push(Step::RepairMetadata);
    }

    // D2 — devirtualisation / algebraic clean-up.
    if facts.has_vm_dispatcher {
        steps.push(Step::DevirtualizeVm);
        steps.push(Step::SimplifyMba);
    }

    // D3 — stacked protectors need another turn of the loop per extra layer.
    if facts.protector_layers > 1 || facts.embedded_pe {
        steps.push(Step::RecursePeel);
    }

    // D4 — always present the result.
    steps.push(Step::Present);

    Plan { steps }
}

/// The next single phase to run from a given one, honouring the facts — the
/// "transition matrix" view of the same graph, useful for a step-by-step driver
/// / GUI timeline. Returns `None` once presentation (D4) is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    D0Extract,
    D1Reconstruct,
    D2Lift,
    D3Recurse,
    D4Present,
    Done,
}

pub fn next_phase(current: Phase, facts: &ArtifactFacts) -> Phase {
    match current {
        Phase::D0Extract => Phase::D1Reconstruct,
        Phase::D1Reconstruct => {
            if facts.has_vm_dispatcher {
                Phase::D2Lift
            } else if facts.protector_layers > 1 || facts.embedded_pe {
                Phase::D3Recurse
            } else {
                Phase::D4Present
            }
        }
        Phase::D2Lift => {
            if facts.protector_layers > 1 || facts.embedded_pe {
                Phase::D3Recurse
            } else {
                Phase::D4Present
            }
        }
        Phase::D3Recurse => Phase::D4Present,
        Phase::D4Present => Phase::Done,
        Phase::Done => Phase::Done,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_managed_assembly_gets_short_plan() {
        let f = ArtifactFacts { is_dotnet: true, ..Default::default() };
        let p = plan(&f);
        assert_eq!(
            p.steps,
            vec![
                Step::DetectRuntime,
                Step::AttachClrProfiler,
                Step::RepairMetadata,
                Step::Present,
            ]
        );
        assert!(!p.contains(Step::NativeUnpackDump));
        assert!(!p.contains(Step::RecursePeel));
    }

    #[test]
    fn matryoshka_reactor_in_themida_gets_full_pipeline() {
        // Native-packed dropper carrying a .NET Reactor image with stripped IL
        // and a custom VM, two protector families → full recursive plan.
        let f = ArtifactFacts {
            packed_native: true,
            embedded_pe: true,
            is_dotnet: true,
            has_stripped_il: true,
            has_vm_dispatcher: true,
            protector_layers: 2,
        };
        let p = plan(&f);
        // Ordering must respect the phase graph.
        assert_eq!(p.steps.first(), Some(&Step::NativeUnpackDump));
        assert_eq!(p.steps.last(), Some(&Step::Present));
        for s in [
            Step::ExtractInnerPe,
            Step::DetectRuntime,
            Step::AttachClrProfiler,
            Step::DumpHiddenIl,
            Step::RepairMetadata,
            Step::DevirtualizeVm,
            Step::SimplifyMba,
            Step::RecursePeel,
        ] {
            assert!(p.contains(s), "missing {s:?}");
        }
        // DumpHiddenIl must come before RepairMetadata.
        let ihl = p.steps.iter().position(|&s| s == Step::DumpHiddenIl).unwrap();
        let rep = p.steps.iter().position(|&s| s == Step::RepairMetadata).unwrap();
        assert!(ihl < rep);
    }

    #[test]
    fn no_hidden_il_skips_dump_step() {
        let f = ArtifactFacts { is_dotnet: true, has_stripped_il: false, ..Default::default() };
        assert!(!plan(&f).contains(Step::DumpHiddenIl));
    }

    #[test]
    fn transition_matrix_walks_to_done() {
        let f = ArtifactFacts { has_vm_dispatcher: true, protector_layers: 2, ..Default::default() };
        let mut cur = Phase::D0Extract;
        let mut seen = Vec::new();
        for _ in 0..8 {
            seen.push(cur);
            if cur == Phase::Done {
                break;
            }
            cur = next_phase(cur, &f);
        }
        assert_eq!(cur, Phase::Done);
        assert!(seen.contains(&Phase::D2Lift));
        assert!(seen.contains(&Phase::D3Recurse));
        assert!(seen.contains(&Phase::D4Present));
    }

    #[test]
    fn simple_sample_skips_lift_and_recurse() {
        let f = ArtifactFacts::default();
        assert_eq!(next_phase(Phase::D1Reconstruct, &f), Phase::D4Present);
    }
}
