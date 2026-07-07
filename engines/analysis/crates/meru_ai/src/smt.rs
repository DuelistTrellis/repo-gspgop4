//! Soundness verifier for LLM hypotheses.
//!
//! Every hypothesis from the LLM must pass a soundness gate before being
//! accepted. Two implementations:
//!
//! - [`SamplingVerifier`]: tests equivalence by evaluating both expressions on
//!   many pseudo-random inputs (uses `meru_mba::equivalent`). Fast, always
//!   available, probabilistically sound.
//! - Future: `Z3Verifier` — proves equivalence via bitvector SMT (the `z3`
//!   crate binding to libz3). Fully sound. Requires libz3 on the system.

/// Verdict from the soundness gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtVerdict {
    /// Hypothesis is equivalent to the original (proved or high-confidence).
    Proved,
    /// Hypothesis is NOT equivalent — a counterexample was found.
    Disproved,
    /// Verifier could not reach a conclusion (timeout, parse error, …).
    Unknown,
}

/// Trait for soundness verification of MBA expression equivalences.
pub trait SmtVerifier: Send + Sync {
    /// Check whether `original` and `candidate` are semantically equivalent
    /// S-expressions over the MBA language.
    fn check_equiv(&self, original: &str, candidate: &str) -> SmtVerdict;

    /// Human name (for logging).
    fn verifier_name(&self) -> &str;
}

/// Sampling-based verifier: tests equivalence on N pseudo-random assignments.
/// Uses `meru_mba::equivalent` (deterministic SplitMix64 PRNG).
///
/// This is the default gate — always available, no external dependencies.
/// Probabilistic: a false-positive (accepting a wrong hypothesis) is possible
/// but extremely unlikely at 1024+ samples.
pub struct SamplingVerifier {
    samples: usize,
}

impl SamplingVerifier {
    pub fn new(samples: usize) -> Self {
        SamplingVerifier { samples: samples.max(64) }
    }
}

impl Default for SamplingVerifier {
    fn default() -> Self {
        SamplingVerifier::new(1024)
    }
}

impl SmtVerifier for SamplingVerifier {
    fn check_equiv(&self, original: &str, candidate: &str) -> SmtVerdict {
        match meru_mba::equivalent(original, candidate, self.samples) {
            Ok(true) => SmtVerdict::Proved,
            Ok(false) => SmtVerdict::Disproved,
            Err(_) => SmtVerdict::Unknown,
        }
    }

    fn verifier_name(&self) -> &str {
        "sampling"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sampling_verifier_proves_identity() {
        let v = SamplingVerifier::default();
        // Known MBA identity: (x ^ y) + 2*(x & y) == x + y.
        assert_eq!(
            v.check_equiv("(+ (^ x y) (* 2 (& x y)))", "(+ x y)"),
            SmtVerdict::Proved
        );
    }

    #[test]
    fn sampling_verifier_disproves_wrong() {
        let v = SamplingVerifier::default();
        // x + y != x ^ y.
        assert_eq!(
            v.check_equiv("(+ x y)", "(^ x y)"),
            SmtVerdict::Disproved
        );
    }

    #[test]
    fn sampling_verifier_unknown_on_bad_parse() {
        let v = SamplingVerifier::default();
        assert_eq!(v.check_equiv("(+ x", "x"), SmtVerdict::Unknown);
    }
}
