//! Program synthesis for **unknown / custom VM handlers** (Singularity Sandbox
//! v11 §9 "generic devirt"; Masterplan v8 Part 1.3).
//!
//! When the VM discovery ([`crate::vm_discovery`]) finds a dispatcher but the
//! handler bodies belong to a protector we have no signature for, we recover
//! each handler's *semantics* from its observed input→output behaviour instead
//! of pattern-matching its code. The pipeline is the project's core principle
//! applied to synthesis:
//!
//! 1. **Enumerate** a small, sound DSL of candidate operations (`a+b`, `a^b`,
//!    `a<<b`, …). This is deterministic and protector-agnostic.
//! 2. Optionally **ask the LLM** ([`Hypothesizer`]) for a candidate S-expression
//!    when enumeration finds nothing (e.g. compound expressions).
//! 3. **Verify** every candidate against *all* observed I/O samples with
//!    `meru_mba::eval` (concrete) — a candidate is accepted only if it
//!    reproduces every sample. The LLM never decides; the samples do.
//!
//! The result is a verified S-expression the VTIL lifter can substitute for the
//! opaque handler, or `None` when nothing reproduces the observations.

use crate::hypothesizer::Hypothesizer;
use std::collections::BTreeMap;

/// One observed execution of a handler: concrete inputs → concrete output.
#[derive(Debug, Clone)]
pub struct IoSample {
    /// Named concrete inputs (e.g. `a`, `b`) for this observation.
    pub inputs: BTreeMap<String, i64>,
    /// The concrete output the handler produced.
    pub output: i64,
}

impl IoSample {
    /// Convenience constructor for the common two-operand `a`,`b` case.
    pub fn binary(a: i64, b: i64, output: i64) -> Self {
        let mut inputs = BTreeMap::new();
        inputs.insert("a".to_string(), a);
        inputs.insert("b".to_string(), b);
        IoSample { inputs, output }
    }
}

/// The outcome of synthesising one handler.
#[derive(Debug, Clone, PartialEq)]
pub struct SynthResult {
    /// The verified semantics as an S-expression (e.g. `(+ a b)`).
    pub sexpr: String,
    /// How the candidate was produced: `"enumeration"` or `"llm"`.
    pub source: String,
    /// Number of I/O samples it was verified against.
    pub verified_samples: usize,
}

/// Synthesises verified semantics for opaque VM handlers.
pub struct HandlerSynthesizer<H: Hypothesizer> {
    hypothesizer: H,
}

impl<H: Hypothesizer> HandlerSynthesizer<H> {
    pub fn new(hypothesizer: H) -> Self {
        HandlerSynthesizer { hypothesizer }
    }

    /// The built-in DSL of binary-operation templates over vars `a`,`b`. Each
    /// is a sound S-expression accepted by `meru_mba`.
    fn binary_templates() -> &'static [&'static str] {
        &[
            "(+ a b)",
            "(- a b)",
            "(* a b)",
            "(^ a b)",
            "(& a b)",
            "(| a b)",
            "(<< a b)",
            "(>> a b)",
            "(+ a (- 0 b))",
            "(- a (- 0 b))",
            "(^ (& a b) (| a b))",
            "(- (| a b) (& a b))",
        ]
    }

    /// True iff `sexpr` reproduces every sample under concrete evaluation.
    fn reproduces_all(sexpr: &str, samples: &[IoSample]) -> bool {
        if samples.is_empty() {
            return false;
        }
        for s in samples {
            match meru_mba::eval(sexpr, &s.inputs) {
                Ok(v) if v == s.output => {}
                _ => return false,
            }
        }
        true
    }

    /// Synthesise semantics for one handler from its observed I/O behaviour.
    ///
    /// `hint` is the (optional) handler byte-block used only to prompt the LLM;
    /// correctness never depends on it. Returns the first candidate that
    /// reproduces *all* samples, enumeration first then LLM.
    pub fn synthesize(&self, samples: &[IoSample], hint: &str) -> Option<SynthResult> {
        if samples.is_empty() {
            return None;
        }

        // 1. Deterministic enumeration over the sound DSL.
        for tmpl in Self::binary_templates() {
            if Self::reproduces_all(tmpl, samples) {
                return Some(SynthResult {
                    sexpr: (*tmpl).to_string(),
                    source: "enumeration".to_string(),
                    verified_samples: samples.len(),
                });
            }
        }

        // 2. LLM hypothesis (only consulted when enumeration fails), then verify
        //    against the *same* concrete samples — the LLM cannot bypass the gate.
        if self.hypothesizer.is_available() {
            let prompt = Self::llm_prompt(samples, hint);
            if let Some(h) = self.hypothesizer.simplify_expr(&prompt) {
                if Self::reproduces_all(&h.content, samples) {
                    return Some(SynthResult {
                        sexpr: h.content,
                        source: "llm".to_string(),
                        verified_samples: samples.len(),
                    });
                }
            }
        }
        None
    }

    /// Render an I/O table into an LLM prompt asking for an S-expression.
    fn llm_prompt(samples: &[IoSample], hint: &str) -> String {
        let mut p = String::from(
            "Given these input/output observations of an unknown VM handler, \
             output ONE S-expression over the input variables that reproduces \
             every row. Observations:\n",
        );
        for s in samples {
            let ins: Vec<String> = s.inputs.iter().map(|(k, v)| format!("{k}={v}")).collect();
            p.push_str(&format!("  {} -> {}\n", ins.join(", "), s.output));
        }
        if !hint.is_empty() {
            p.push_str(&format!("Handler bytes (hex, hint only): {hint}\n"));
        }
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hypothesizer::{Hypothesis, NullHypothesizer};

    /// A stub hypothesizer that always returns a fixed S-expression, so we can
    /// exercise the LLM branch deterministically.
    struct FixedHypothesizer(&'static str);
    impl Hypothesizer for FixedHypothesizer {
        fn simplify_expr(&self, _prompt: &str) -> Option<Hypothesis> {
            Some(Hypothesis { content: self.0.to_string(), confidence: 0.9, cached: false })
        }
        fn classify_handler(&self, _b: &[u8]) -> Option<Hypothesis> {
            None
        }
        fn explain_method(&self, _b: &str) -> Option<Hypothesis> {
            None
        }
        fn is_available(&self) -> bool {
            true
        }
        fn backend_name(&self) -> &str {
            "fixed-test"
        }
    }

    fn add_samples() -> Vec<IoSample> {
        vec![
            IoSample::binary(2, 3, 5),
            IoSample::binary(10, 7, 17),
            IoSample::binary(-4, 4, 0),
            IoSample::binary(100, 23, 123),
        ]
    }

    #[test]
    fn enumeration_recovers_addition() {
        let synth = HandlerSynthesizer::new(NullHypothesizer);
        let r = synth.synthesize(&add_samples(), "").expect("should synth");
        assert_eq!(r.source, "enumeration");
        assert_eq!(r.sexpr, "(+ a b)");
        assert_eq!(r.verified_samples, 4);
    }

    #[test]
    fn enumeration_recovers_xor() {
        let samples = vec![
            IoSample::binary(0b1100, 0b1010, 0b0110),
            IoSample::binary(0xFF, 0x0F, 0xF0),
            IoSample::binary(5, 5, 0),
        ];
        let synth = HandlerSynthesizer::new(NullHypothesizer);
        let r = synth.synthesize(&samples, "").expect("should synth");
        assert_eq!(r.sexpr, "(^ a b)");
    }

    #[test]
    fn null_hypothesizer_fails_gracefully_on_unknown_op() {
        // Multiplication-by-constant-plus is outside the template DSL; with no
        // LLM there is nothing to fall back to.
        let samples = vec![
            IoSample::binary(1, 1, 100),
            IoSample::binary(2, 2, 200),
        ];
        let synth = HandlerSynthesizer::new(NullHypothesizer);
        assert!(synth.synthesize(&samples, "").is_none());
    }

    #[test]
    fn llm_candidate_is_accepted_only_when_it_reproduces_samples() {
        // Enumeration cannot express (a+b)*2; a correct LLM guess passes the gate.
        let samples = vec![
            IoSample::binary(1, 2, 6),
            IoSample::binary(3, 4, 14),
            IoSample::binary(10, 0, 20),
        ];
        let good = HandlerSynthesizer::new(FixedHypothesizer("(* (+ a b) 2)"));
        let r = good.synthesize(&samples, "deadbeef").expect("llm should synth");
        assert_eq!(r.source, "llm");
        assert_eq!(r.sexpr, "(* (+ a b) 2)");
    }

    #[test]
    fn wrong_llm_candidate_is_rejected() {
        let samples = vec![
            IoSample::binary(1, 2, 6),
            IoSample::binary(3, 4, 14),
        ];
        // LLM hallucinates (+ a b); it fails the samples and must be rejected.
        let bad = HandlerSynthesizer::new(FixedHypothesizer("(+ a b)"));
        assert!(bad.synthesize(&samples, "").is_none());
    }

    #[test]
    fn empty_samples_is_none() {
        let synth = HandlerSynthesizer::new(NullHypothesizer);
        assert!(synth.synthesize(&[], "").is_none());
    }
}
