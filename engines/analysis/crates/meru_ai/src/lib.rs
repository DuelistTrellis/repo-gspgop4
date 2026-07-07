//! `meru_ai` — neuro-symbolic AI engine for MeruDevTools (Singularity Sandbox v11).
//!
//! Provides the local-LLM hypothesis → SMT/sampling verification → e-graph
//! rule-mining loop described in the design doc §3.5. The LLM never patches
//! binaries directly; every hypothesis passes through a soundness gate before
//! the result is accepted.
//!
//! # Architecture
//!
//! ```text
//! expression / handler / block
//!        │
//!   [1] meru_mba (e-graph) ──► collapsed? ──► YES ──► done (0 LLM calls)
//!        │ NO
//!   [2] LLM hypothesis (GBNF, temp=0, cache)
//!        │
//!   [3] Soundness verifier (sampling / Z3)
//!        ├─ PROVED  → accept + mine new e-graph rule
//!        └─ FAILED  → reject hypothesis, keep original
//! ```

mod cache;
mod cegis;
mod certificate;
mod cff;
mod cil;
mod diff_devirt;
mod engine;
mod ensemble;
mod forced_exec;
mod generic_devirt;
mod grammars;
mod handler_classifier;
mod handler_synth;
mod hypothesizer;
mod lift;
mod llama_client;
mod neuro_symbolic;
mod rule_store;
mod smt;
mod threat_detect;
mod vm_discovery;

pub use cache::ResponseCache;
pub use cegis::{CegisFailure, CegisResult, CegisSynthesizer, Oracle};
pub use certificate::EquivCertificate;
pub use diff_devirt::{DifferentialAnalyzer, PredicateClass, PredicateVerdict};
pub use ensemble::EnsembleHypothesizer;
pub use rule_store::{MinedRule, RuleStore};
pub use cff::{
    run_cfg, run_flat, unflatten_verified, Block, Edge, FlatFunction, RecoveredCfg, UnflattenResult,
};
pub use cil::{emit as emit_cil, emit_verified as emit_cil_verified, CleanMethod, Cil, EmitResult};
pub use engine::{register, AiEngine};
pub use forced_exec::ForcedExecutor;
pub use generic_devirt::{
    devirtualize_method, CleanMethodResult, GenericDevirt, GenericDevirtReport, HandlerObservation,
    RecoveredHandler,
};
pub use grammars::{GRAMMAR_HANDLER_JSON, GRAMMAR_MBA_SEXPR, GRAMMAR_TRIAGE_JSON};
pub use lift::{lift_sexpr, lift_verified, VarSlots};
pub use handler_classifier::{HandlerTag, LlmHandlerClassifier};
pub use handler_synth::{HandlerSynthesizer, IoSample, SynthResult};
pub use hypothesizer::{Hypothesis, Hypothesizer, NullHypothesizer};
pub use llama_client::LlamaCppClient;
pub use neuro_symbolic::{NeuroSymbolic, SimplifyResult};
pub use smt::{SmtVerdict, SmtVerifier, SamplingVerifier};
pub use threat_detect::{
    ring_coverage, RingCoverage, RingThreatDetector, RingThreatReport, ThreatLevel,
};
pub use vm_discovery::{
    DispatchCandidate, TraceDispatchCandidate, TraceVmDiscovery, VmDiscovery,
};
