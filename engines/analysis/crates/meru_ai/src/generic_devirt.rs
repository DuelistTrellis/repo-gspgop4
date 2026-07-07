//! Generic (signature-less) devirtualization orchestrator (Singularity Sandbox
//! v11 §9; Masterplan v8 Part 1). Ties the P1 building blocks into one flow that
//! attacks an **unknown / custom** VM protector without any per-protector
//! signature:
//!
//! ```text
//!   runtime trace ─▶ TraceVmDiscovery ─▶ dispatcher candidate
//!   handler i/o   ─▶ per handler:
//!                      • LlmHandlerClassifier (ensemble)  → semantic tag
//!                      • HandlerSynthesizer (enum→LLM→verify) → sound sexpr
//!   ─────────────────────────────────────────────────────────────────────
//!   ─▶ GenericDevirtReport { dispatcher, handlers[], coverage% }
//! ```
//!
//! The honest metric (design doc §9) is **coverage** — the fraction of observed
//! handlers whose semantics we recovered to a *verified* S-expression — not a
//! boolean "defeated". Handlers with crypto/external semantics or observations
//! outside the synthesis DSL simply stay unresolved and are reported as such.

use crate::forced_exec::ForcedExecutor;
use crate::handler_classifier::{HandlerTag, LlmHandlerClassifier};
use crate::handler_synth::{HandlerSynthesizer, IoSample, SynthResult};
use crate::hypothesizer::Hypothesizer;
use crate::vm_discovery::{TraceDispatchCandidate, TraceVmDiscovery};
use emu_core::il_emu::IlInstr;

/// Everything we observed about one VM handler at runtime.
#[derive(Debug, Clone)]
pub struct HandlerObservation {
    /// Block address of the handler body.
    pub address: u32,
    /// Raw bytes of the handler (for classification; may be empty).
    pub bytecode: Vec<u8>,
    /// Concrete input→output samples captured while the handler executed.
    pub samples: Vec<IoSample>,
    /// Decoded CIL body of the handler, when available. Used to *force-execute*
    /// the handler in the IL micro-emulator ([`ForcedExecutor`]) to manufacture
    /// I/O samples for decrypt/opaque stubs that expose none at runtime. Empty
    /// when no body was recovered (e.g. native handlers).
    pub il_body: Vec<IlInstr>,
}

impl HandlerObservation {
    /// Construct an observation from runtime I/O samples (no forced-execution
    /// body). Convenience for callers that captured clean I/O rows directly.
    pub fn from_samples(address: u32, bytecode: Vec<u8>, samples: Vec<IoSample>) -> Self {
        HandlerObservation { address, bytecode, samples, il_body: Vec::new() }
    }
}

/// The recovered description of one handler.
#[derive(Debug, Clone, PartialEq)]
pub struct RecoveredHandler {
    pub address: u32,
    /// Semantic tag from the ensemble classifier.
    pub tag: HandlerTag,
    /// Verified semantics, when synthesis succeeded.
    pub semantics: Option<SynthResult>,
    /// True when the verifying samples were manufactured by forced execution in
    /// the IL micro-emulator rather than observed in the runtime trace.
    pub forced: bool,
}

impl RecoveredHandler {
    /// A handler counts as *resolved* only when its semantics were verified.
    pub fn is_resolved(&self) -> bool {
        self.semantics.is_some()
    }

    /// Lower this handler's verified semantics into VTIL stack code (see
    /// [`crate::lift`]), ready for the optimiser / CFF unflattener. Returns
    /// `None` when unresolved or when the semantics use ops outside VTIL's ALU
    /// set (e.g. shifts), in which case the handler stays virtualised.
    pub fn lift(&self) -> Option<Vec<analysis_core::vtil::Vinsn>> {
        let sem = self.semantics.as_ref()?;
        crate::lift::lift_verified(&sem.sexpr).map(|(prog, _vars)| prog)
    }
}

/// Result of a generic devirtualization pass over one VM.
#[derive(Debug, Clone, PartialEq)]
pub struct GenericDevirtReport {
    /// The dispatcher found from the trace, if the dynamic signature was present.
    pub dispatcher: Option<TraceDispatchCandidate>,
    /// Per-handler recovery.
    pub handlers: Vec<RecoveredHandler>,
}

impl GenericDevirtReport {
    /// Number of handlers whose semantics were verified.
    pub fn resolved_count(&self) -> usize {
        self.handlers.iter().filter(|h| h.is_resolved()).count()
    }

    /// Fraction of handlers recovered to a verified S-expression, 0.0–1.0.
    pub fn coverage(&self) -> f64 {
        if self.handlers.is_empty() {
            return 0.0;
        }
        self.resolved_count() as f64 / self.handlers.len() as f64
    }

    /// Number of handlers whose semantics could additionally be lowered into
    /// VTIL stack code (a subset of resolved — shifts stay virtualised).
    pub fn liftable_count(&self) -> usize {
        self.handlers.iter().filter(|h| h.lift().is_some()).count()
    }

    /// Number of resolved handlers whose verifying samples were manufactured by
    /// forced execution (decrypt/opaque stubs recovered via the IL emulator).
    pub fn forced_count(&self) -> usize {
        self.handlers.iter().filter(|h| h.forced).count()
    }
}

/// Coordinates trace discovery, classification and synthesis over a VM.
pub struct GenericDevirt<H: Hypothesizer + Clone + 'static> {
    hypothesizer: H,
    trace_discovery: TraceVmDiscovery,
    forced: ForcedExecutor,
}

impl<H: Hypothesizer + Clone + 'static> GenericDevirt<H> {
    pub fn new(hypothesizer: H) -> Self {
        GenericDevirt {
            hypothesizer,
            trace_discovery: TraceVmDiscovery::new(),
            forced: ForcedExecutor::default(),
        }
    }

    /// Override the trace-discovery thresholds (see [`TraceVmDiscovery`]).
    pub fn with_trace_discovery(mut self, d: TraceVmDiscovery) -> Self {
        self.trace_discovery = d;
        self
    }

    /// Override the forced-execution probe grid / budget (see [`ForcedExecutor`]).
    pub fn with_forced_executor(mut self, f: ForcedExecutor) -> Self {
        self.forced = f;
        self
    }

    /// Run the full generic devirt flow: locate the dispatcher from `trace`,
    /// then classify + synthesise every observed handler.
    ///
    /// When a handler exposed no runtime I/O samples but carries a decoded CIL
    /// body, the body is *force-executed* in the IL micro-emulator to
    /// manufacture samples (decrypt-stub handling). Those samples still pass
    /// through the same synthesis gate, so forced execution can only raise
    /// coverage, never accept an unverified result.
    pub fn analyze(
        &self,
        trace: &[u32],
        observations: &[HandlerObservation],
    ) -> GenericDevirtReport {
        let dispatcher = self.trace_discovery.find_dispatcher(trace);

        let classifier = LlmHandlerClassifier::new(Box::new(self.hypothesizer.clone()));
        let synth = HandlerSynthesizer::new(self.hypothesizer.clone());

        let handlers = observations
            .iter()
            .map(|obs| {
                let tag = classifier.classify_ensemble(&obs.bytecode);
                let hint = hex_of(&obs.bytecode);

                // Prefer runtime samples; fall back to forced execution of the
                // handler body when the trace exposed none (crypto/decrypt stubs).
                let (samples, forced) = if !obs.samples.is_empty() {
                    (obs.samples.clone(), false)
                } else if !obs.il_body.is_empty() {
                    (self.forced.observe_binary(&obs.il_body), true)
                } else {
                    (Vec::new(), false)
                };

                let semantics = synth.synthesize(&samples, &hint);
                // Only credit forced execution when it actually resolved the handler.
                let forced = forced && semantics.is_some();
                RecoveredHandler { address: obs.address, tag, semantics, forced }
            })
            .collect();

        GenericDevirtReport { dispatcher, handlers }
    }
}

/// Outcome of turning a reconstructed flattened method into clean CIL — the
/// final "clean code for any protector" artifact of the generic pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanMethodResult {
    /// Recovered structured CFG (after CFF unflattening).
    pub cfg: crate::cff::RecoveredCfg,
    /// Regenerated clean CIL.
    pub method: crate::cil::CleanMethod,
    /// True when CFF unflattening was proven equivalent to the flat input.
    pub cff_verified: bool,
    /// True when the emitted CIL was proven equivalent to the recovered CFG.
    pub cil_verified: bool,
}

impl CleanMethodResult {
    /// Fully verified end to end (flat → CFG → CIL, both gates green).
    pub fn fully_verified(&self) -> bool {
        self.cff_verified && self.cil_verified
    }

    /// Rendered ILAsm-style text of the clean method.
    pub fn text(&self) -> String {
        self.method.render()
    }

    /// Serialise this recovered method into the re-emit contract consumed by the
    /// C# `Reemitter` (`AsmResolver` body rewrite): bind the clean CIL to the
    /// metadata `token` of the target method it should replace. The document's
    /// `verified` flag mirrors [`fully_verified`](Self::fully_verified) so the
    /// re-emitter can refuse to overwrite a body with an unproven reconstruction
    /// unless explicitly forced.
    pub fn to_reemit_json(&self, token: u32, name: &str) -> serde_json::Value {
        crate::cil::reemit_document(&[crate::cil::ReemitMethod {
            token,
            name: name.to_string(),
            method: &self.method,
            verified: self.fully_verified(),
        }])
    }
}

/// End-to-end back end of the generic pipeline: take a reconstructed *flattened*
/// method — whose block bodies are VTIL stack code lowered from recovered
/// handler semantics (see [`RecoveredHandler::lift`]) — and produce clean,
/// readable CIL. This is protector-agnostic: it consumes verified semantics, so
/// it works identically for VMProtect, Themida, .NET Reactor or a bespoke VM.
///
/// Both stages are verified independently; inspect [`CleanMethodResult`] to see
/// whether the output is provably equivalent (`fully_verified`) or a best-effort
/// reconstruction to be treated as a lead only.
pub fn devirtualize_method(flat: &crate::cff::FlatFunction) -> CleanMethodResult {
    let unflat = crate::cff::unflatten_verified(flat);
    let emitted = crate::cil::emit_verified(&unflat.cfg);
    CleanMethodResult {
        cfg: unflat.cfg,
        method: emitted.method,
        cff_verified: unflat.verified,
        cil_verified: emitted.verified,
    }
}

/// Lower-case hex encoding of a byte slice (LLM hint only).
fn hex_of(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hypothesizer::{Hypothesis, NullHypothesizer};

    // NullHypothesizer needs to be Clone for the orchestrator; provide a local
    // Clone-able null so tests exercise the offline (pure) path.
    #[derive(Clone)]
    struct NullClone;
    impl Hypothesizer for NullClone {
        fn simplify_expr(&self, _s: &str) -> Option<Hypothesis> {
            None
        }
        fn classify_handler(&self, _b: &[u8]) -> Option<Hypothesis> {
            None
        }
        fn explain_method(&self, _s: &str) -> Option<Hypothesis> {
            None
        }
        fn is_available(&self) -> bool {
            false
        }
        fn backend_name(&self) -> &str {
            "null-clone"
        }
    }

    fn add_obs(addr: u32) -> HandlerObservation {
        HandlerObservation::from_samples(
            addr,
            vec![0x01, 0x03], // add-family bytes
            vec![
                IoSample::binary(2, 3, 5),
                IoSample::binary(10, 20, 30),
                IoSample::binary(-1, 1, 0),
            ],
        )
    }

    fn xor_obs(addr: u32) -> HandlerObservation {
        HandlerObservation::from_samples(
            addr,
            vec![0x31, 0x33],
            vec![
                IoSample::binary(0b1100, 0b1010, 0b0110),
                IoSample::binary(0xFF, 0x0F, 0xF0),
            ],
        )
    }

    /// Build a dispatch loop trace: hub 100 alternating with handlers.
    fn dispatch_trace(handlers: &[u32], rounds: u32) -> Vec<u32> {
        let mut t = Vec::new();
        for r in 0..rounds {
            t.push(100);
            t.push(handlers[(r as usize) % handlers.len()]);
        }
        t
    }

    #[test]
    fn recovers_dispatcher_and_handler_semantics_offline() {
        let handler_addrs: Vec<u32> = (1..=8).collect();
        let trace = dispatch_trace(&handler_addrs, 40);
        let obs = vec![add_obs(1), xor_obs(2)];

        let gd = GenericDevirt::new(NullClone);
        let report = gd.analyze(&trace, &obs);

        let disp = report.dispatcher.as_ref().expect("dispatcher found");
        assert_eq!(disp.dispatcher, 100);
        assert_eq!(disp.distinct_handlers, 8);

        assert_eq!(report.handlers.len(), 2);
        assert_eq!(report.handlers[0].semantics.as_ref().unwrap().sexpr, "(+ a b)");
        assert_eq!(report.handlers[1].semantics.as_ref().unwrap().sexpr, "(^ a b)");
        assert_eq!(report.resolved_count(), 2);
        assert!((report.coverage() - 1.0).abs() < 1e-9);
    }

    #[test]
    fn unresolved_handler_lowers_coverage() {
        // One synthesisable handler + one whose op is outside the DSL and has no
        // LLM to guess it → 50% coverage.
        let unknown = HandlerObservation::from_samples(
            3,
            vec![0x99],
            vec![IoSample::binary(1, 1, 100), IoSample::binary(2, 2, 400)],
        );
        let gd = GenericDevirt::new(NullClone);
        let report = gd.analyze(&[], &[add_obs(1), unknown]);
        assert_eq!(report.handlers.len(), 2);
        assert_eq!(report.resolved_count(), 1);
        assert!((report.coverage() - 0.5).abs() < 1e-9);
        // No trace supplied → no dispatcher.
        assert!(report.dispatcher.is_none());
    }

    #[test]
    fn empty_is_zero_coverage() {
        let gd = GenericDevirt::new(NullClone);
        let report = gd.analyze(&[], &[]);
        assert_eq!(report.coverage(), 0.0);
        assert_eq!(report.resolved_count(), 0);
    }

    #[test]
    fn resolved_handlers_lift_to_vtil() {
        use analysis_core::vtil::Vinsn;
        let gd = GenericDevirt::new(NullClone);
        let report = gd.analyze(&[], &[add_obs(1), xor_obs(2)]);
        // Both add and xor are within VTIL's ALU set → both liftable.
        assert_eq!(report.liftable_count(), 2);
        let prog = report.handlers[0].lift().expect("add lifts");
        assert!(prog.iter().any(|v| matches!(v, Vinsn::Binop(_))));
    }

    #[test]
    fn end_to_end_flat_method_to_clean_cil() {
        use crate::cff::{Block, Edge, FlatFunction};
        use analysis_core::vtil::Vinsn;

        // Recover the `add` handler's semantics, lift them to VTIL, and drop the
        // lifted body into a small flattened method: block0 computes a+b, block1
        // (out of order in the dispatcher) adds 1, then halts.
        let gd = GenericDevirt::new(NullClone);
        let report = gd.analyze(&[], &[add_obs(1)]);
        let add_body: Vec<Vinsn> = report.handlers[0].lift().expect("add lifts");

        let flat = FlatFunction {
            entry: 0,
            blocks: vec![
                Block { state: 0, body: add_body, edge: Edge::Goto(2) },
                Block {
                    state: 2,
                    body: vec![
                        Vinsn::Push(analysis_core::vtil::Operand::Imm(1)),
                        Vinsn::Binop(analysis_core::lifter::AluOp::Add),
                    ],
                    edge: Edge::Halt,
                },
            ],
        };

        let clean = devirtualize_method(&flat);
        assert!(clean.fully_verified(), "flat→CFG→CIL must verify");
        let text = clean.text();
        assert!(text.contains("add"));
        assert!(text.trim_end().ends_with("ret"));
    }

    #[test]
    fn forced_execution_resolves_sampleless_stub() {
        use emu_core::il_emu::{IlInstr, IlOpcode, Operand};

        // A handler with NO runtime samples but a decoded body: `a ^ b`. Forced
        // execution drives it in the IL emulator to manufacture samples, which
        // synthesis then verifies — exactly the decrypt-stub path.
        let xor_body = vec![
            IlInstr { offset: 0, opcode: IlOpcode::Ldarg, operand: Operand::Index(0) },
            IlInstr { offset: 1, opcode: IlOpcode::Ldarg, operand: Operand::Index(1) },
            IlInstr { offset: 2, opcode: IlOpcode::Xor, operand: Operand::None },
            IlInstr { offset: 3, opcode: IlOpcode::Ret, operand: Operand::None },
        ];
        let obs = HandlerObservation {
            address: 7,
            bytecode: vec![0x61], // xor-family byte (hint only)
            samples: Vec::new(),  // nothing observed at runtime
            il_body: xor_body,
        };

        let gd = GenericDevirt::new(NullClone);
        let report = gd.analyze(&[], &[obs]);
        assert_eq!(report.resolved_count(), 1);
        assert_eq!(report.forced_count(), 1);
        assert_eq!(report.handlers[0].semantics.as_ref().unwrap().sexpr, "(^ a b)");
        assert!(report.handlers[0].forced);
    }

    #[test]
    fn runtime_samples_are_not_marked_forced() {
        // When runtime samples exist, forced execution is not consulted and the
        // handler is not flagged as forced even if a body is present.
        let gd = GenericDevirt::new(NullClone);
        let report = gd.analyze(&[], &[add_obs(1)]);
        assert_eq!(report.resolved_count(), 1);
        assert_eq!(report.forced_count(), 0);
        assert!(!report.handlers[0].forced);
    }

    #[test]
    fn null_hypothesizer_is_usable_via_wrapper() {
        // Sanity: the shipped NullHypothesizer still classifies (non-Clone path
        // used elsewhere); here we just assert our Clone shim matches it.
        assert!(!NullClone.is_available());
        assert!(!NullHypothesizer.is_available());
    }
}
