//! CEGIS — counter-example-guided inductive synthesis (INNOVATIONS-NEXTGEN
//! §2). The plain synthesiser ([`crate::handler_synth`]) accepts a candidate
//! that reproduces the *samples it was given*; if those samples are too few or
//! too uniform, a wrong-but-consistent expression can slip through. CEGIS
//! closes that hole by pairing the synthesiser with an **oracle** (ground truth
//! for any input — supplied by forced-execution in the IL emulator, or by a
//! runtime trace) and iterating:
//!
//! ```text
//!   samples := seed
//!   loop:
//!       cand := synth(samples)                 ── propose
//!       cex  := find input where cand ≠ oracle ── refute
//!       if no cex: return cand (verified)      ── converged
//!       samples += (cex, oracle(cex))          ── learn, retry
//! ```
//!
//! The counter-example search is a deterministic pseudo-random sweep over the
//! input domain (SplitMix64), so results are reproducible. The oracle is *the*
//! authority — the LLM/enumerator only proposes; a candidate is returned only
//! after it survives the refutation sweep.

use crate::handler_synth::{HandlerSynthesizer, IoSample, SynthResult};
use crate::hypothesizer::Hypothesizer;
use std::collections::BTreeMap;

/// Ground-truth output for a set of named inputs (forced-exec / runtime trace).
pub type Oracle<'a> = dyn Fn(&BTreeMap<String, i64>) -> i64 + 'a;

/// Outcome of a CEGIS run.
#[derive(Debug, Clone, PartialEq)]
pub struct CegisResult {
    /// The verified semantics.
    pub synth: SynthResult,
    /// Number of counter-example refinement rounds performed (0 = seed sufficed).
    pub rounds: u32,
    /// Total samples the winning candidate was verified against (seed + cex).
    pub total_samples: usize,
}

/// Why a CEGIS run stopped without a verified result.
#[derive(Debug, Clone, PartialEq)]
pub enum CegisFailure {
    /// The synthesiser produced no candidate for the current sample set.
    NoCandidate { rounds: u32 },
    /// Round budget exhausted while still finding counter-examples.
    BudgetExhausted { rounds: u32 },
}

/// Deterministic SplitMix64 — matches the PRNG family used by `meru_mba`.
struct SplitMix64(u64);
impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// CEGIS driver over the sound handler synthesiser.
pub struct CegisSynthesizer<H: Hypothesizer> {
    synth: HandlerSynthesizer<H>,
    /// Max refinement rounds before giving up.
    max_rounds: u32,
    /// Counter-examples probed per round.
    probes_per_round: u32,
}

impl<H: Hypothesizer> CegisSynthesizer<H> {
    pub fn new(hypothesizer: H) -> Self {
        CegisSynthesizer {
            synth: HandlerSynthesizer::new(hypothesizer),
            max_rounds: 16,
            probes_per_round: 4096,
        }
    }

    pub fn with_budget(mut self, max_rounds: u32, probes_per_round: u32) -> Self {
        self.max_rounds = max_rounds;
        self.probes_per_round = probes_per_round;
        self
    }

    /// Synthesise semantics for the two-operand `a`,`b` handler class, using
    /// `oracle` as ground truth. `seed` are any samples already observed; pass
    /// an empty slice to bootstrap purely from the oracle.
    pub fn synthesize_binary(
        &self,
        seed: &[IoSample],
        hint: &str,
        oracle: &Oracle<'_>,
    ) -> Result<CegisResult, CegisFailure> {
        let mut samples: Vec<IoSample> = seed.to_vec();
        // Bootstrap: an empty seed cannot drive the synthesiser, so probe a few
        // fixed diverse points from the oracle first.
        if samples.is_empty() {
            for &(a, b) in &[(0i64, 0i64), (1, 0), (0, 1), (3, 5), (255, 1), (-4, 4)] {
                samples.push(binary_oracle_sample(a, b, oracle));
            }
        }

        for round in 0..self.max_rounds {
            let cand = match self.synth.synthesize(&samples, hint) {
                Some(c) => c,
                None => return Err(CegisFailure::NoCandidate { rounds: round }),
            };

            match self.find_counterexample(&cand.sexpr, oracle, round) {
                Some(cex) => samples.push(cex),
                None => {
                    return Ok(CegisResult {
                        total_samples: samples.len(),
                        rounds: round,
                        synth: SynthResult { verified_samples: samples.len(), ..cand },
                    });
                }
            }
        }
        Err(CegisFailure::BudgetExhausted { rounds: self.max_rounds })
    }

    /// Sweep the input domain for an assignment where the candidate disagrees
    /// with the oracle. Returns the oracle-labelled counter-example, or `None`
    /// if none was found within the probe budget.
    fn find_counterexample(
        &self,
        sexpr: &str,
        oracle: &Oracle<'_>,
        round: u32,
    ) -> Option<IoSample> {
        // Seed varies per round so successive sweeps explore fresh points.
        let mut rng = SplitMix64(0xC0FF_EE00 ^ (round as u64).wrapping_mul(0x1000_0001B3));
        // A few structured edge points first, then random.
        let edges = [(0i64, 0i64), (i64::MIN, 0), (i64::MAX, 1), (-1, -1), (1 << 32, 1)];
        for &(a, b) in &edges {
            if let Some(cex) = self.check_point(sexpr, a, b, oracle) {
                return Some(cex);
            }
        }
        for _ in 0..self.probes_per_round {
            let a = rng.next() as i64;
            let b = rng.next() as i64;
            if let Some(cex) = self.check_point(sexpr, a, b, oracle) {
                return Some(cex);
            }
        }
        None
    }

    /// Return a counter-example sample iff `sexpr(a,b) != oracle(a,b)`.
    fn check_point(&self, sexpr: &str, a: i64, b: i64, oracle: &Oracle<'_>) -> Option<IoSample> {
        let mut inputs = BTreeMap::new();
        inputs.insert("a".to_string(), a);
        inputs.insert("b".to_string(), b);
        let truth = oracle(&inputs);
        match meru_mba::eval(sexpr, &inputs) {
            Ok(v) if v == truth => None,
            // Disagreement (or the candidate failed to evaluate here) → learn it.
            _ => Some(IoSample { inputs, output: truth }),
        }
    }
}

fn binary_oracle_sample(a: i64, b: i64, oracle: &Oracle<'_>) -> IoSample {
    let mut inputs = BTreeMap::new();
    inputs.insert("a".to_string(), a);
    inputs.insert("b".to_string(), b);
    let output = oracle(&inputs);
    IoSample { inputs, output }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hypothesizer::NullHypothesizer;

    #[test]
    fn converges_on_addition_from_empty_seed() {
        let cegis = CegisSynthesizer::new(NullHypothesizer);
        let oracle = |m: &BTreeMap<String, i64>| m["a"].wrapping_add(m["b"]);
        let r = cegis.synthesize_binary(&[], "", &oracle).expect("should converge");
        assert_eq!(r.synth.sexpr, "(+ a b)");
    }

    #[test]
    fn refutes_overfit_seed_then_converges() {
        // A degenerate seed where a==b so (+ a b) and (* 2 a) and (<< a 1) all
        // agree — CEGIS must probe past it and pin the real function (xor).
        let cegis = CegisSynthesizer::new(NullHypothesizer);
        let oracle = |m: &BTreeMap<String, i64>| m["a"] ^ m["b"];
        let seed = vec![IoSample::binary(0, 0, 0), IoSample::binary(5, 5, 0)];
        let r = cegis.synthesize_binary(&seed, "", &oracle).expect("should converge");
        assert_eq!(r.synth.sexpr, "(^ a b)");
        // It needed at least one refinement round to escape the overfit seed.
        assert!(r.total_samples > seed.len());
    }

    #[test]
    fn subtraction_recovered() {
        let cegis = CegisSynthesizer::new(NullHypothesizer);
        let oracle = |m: &BTreeMap<String, i64>| m["a"].wrapping_sub(m["b"]);
        let r = cegis.synthesize_binary(&[], "", &oracle).expect("should converge");
        assert_eq!(r.synth.sexpr, "(- a b)");
    }

    #[test]
    fn no_candidate_when_outside_dsl_and_no_llm() {
        // a*b + 1 is not in the enumeration DSL and there is no LLM.
        let cegis = CegisSynthesizer::new(NullHypothesizer);
        let oracle = |m: &BTreeMap<String, i64>| m["a"].wrapping_mul(m["b"]).wrapping_add(1);
        let err = cegis.synthesize_binary(&[], "", &oracle).unwrap_err();
        match err {
            CegisFailure::NoCandidate { .. } | CegisFailure::BudgetExhausted { .. } => {}
        }
    }
}
