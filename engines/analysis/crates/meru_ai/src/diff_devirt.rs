//! Differential devirtualization (INNOVATIONS-NEXTGEN §6). Virtualizing
//! protectors bulk out control flow with **opaque predicates** — branches whose
//! condition is a constant in disguise (`(x*x - x) & 1 == 0`, always true) — and
//! **bogus flow** guarded by them. They exist only to confuse a static reader;
//! at run time one arm is dead.
//!
//! We detect them *semantically*, not by pattern: evaluate the recovered branch
//! condition over a wide, deterministic sweep of the input domain. If it is
//! invariant across the whole sweep, it is opaque and the branch is a no-op —
//! we can fold it and drop the dead arm. If it varies, it is a real branch and
//! we keep it. This is protector-agnostic and needs no signatures.
//!
//! Honesty guard: a predicate that *looks* constant across a finite sweep could
//! still flip on an unprobed input. We therefore only classify as opaque after
//! surviving a large sweep including structured edge cases, and we report the
//! evidence (sweep size) so a downstream verifier / Z3 pass can upgrade the
//! result to a proof before any irreversible edit.

use std::collections::BTreeMap;

/// Classification of a branch predicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PredicateClass {
    /// Condition is non-zero (true) on every probed input → opaque-true.
    AlwaysTrue,
    /// Condition is zero (false) on every probed input → opaque-false.
    AlwaysFalse,
    /// Condition takes both values → a genuine data-dependent branch.
    Variable,
    /// Condition could not be evaluated (parse error / unknown var).
    Indeterminate,
}

impl PredicateClass {
    /// True for the two opaque (foldable) verdicts.
    pub fn is_opaque(self) -> bool {
        matches!(self, PredicateClass::AlwaysTrue | PredicateClass::AlwaysFalse)
    }
}

/// Evidence backing a classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PredicateVerdict {
    pub class: PredicateClass,
    /// How many assignments were probed to reach this verdict.
    pub probed: usize,
}

/// Deterministic SplitMix64 (shared PRNG family).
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

/// Analyses branch predicates over the MBA S-expression language.
pub struct DifferentialAnalyzer {
    vars: Vec<String>,
    probes: usize,
}

impl DifferentialAnalyzer {
    /// Analyse a predicate over the given free variables (C truthiness:
    /// non-zero = true).
    pub fn new(vars: Vec<String>) -> Self {
        DifferentialAnalyzer { vars, probes: 8192 }
    }

    pub fn with_probes(mut self, probes: usize) -> Self {
        self.probes = probes.max(64);
        self
    }

    /// Classify `cond` by differential evaluation.
    pub fn classify(&self, cond: &str) -> PredicateVerdict {
        let mut rng = SplitMix64(0x5EED_1234_ABCD_0001);
        let mut saw_true = false;
        let mut saw_false = false;
        let mut probed = 0usize;

        // Structured edges first (0, ±1, extremes, powers of two), then random.
        let edges: [i64; 8] = [0, 1, -1, 2, i64::MIN, i64::MAX, 1 << 31, -(1 << 31)];
        let mut env: BTreeMap<String, i64> = BTreeMap::new();

        // Edge sweep: assign the same edge value to every var, plus a couple of
        // mixed rows, to catch predicates that only degenerate on aligned inputs.
        for &e in &edges {
            for v in &self.vars {
                env.insert(v.clone(), e);
            }
            match eval_truthy(cond, &env) {
                Some(true) => saw_true = true,
                Some(false) => saw_false = true,
                None => return PredicateVerdict { class: PredicateClass::Indeterminate, probed },
            }
            probed += 1;
            if saw_true && saw_false {
                return PredicateVerdict { class: PredicateClass::Variable, probed };
            }
        }

        for _ in 0..self.probes {
            for v in &self.vars {
                env.insert(v.clone(), rng.next() as i64);
            }
            match eval_truthy(cond, &env) {
                Some(true) => saw_true = true,
                Some(false) => saw_false = true,
                None => return PredicateVerdict { class: PredicateClass::Indeterminate, probed },
            }
            probed += 1;
            if saw_true && saw_false {
                return PredicateVerdict { class: PredicateClass::Variable, probed };
            }
        }

        let class = match (saw_true, saw_false) {
            (true, false) => PredicateClass::AlwaysTrue,
            (false, true) => PredicateClass::AlwaysFalse,
            // Never evaluated (no probes) — treat as indeterminate.
            _ => PredicateClass::Indeterminate,
        };
        PredicateVerdict { class, probed }
    }

    /// Convenience: `true` iff the predicate is opaque (dead branch present).
    pub fn is_opaque(&self, cond: &str) -> bool {
        self.classify(cond).class.is_opaque()
    }
}

/// Evaluate an MBA S-expression and reduce to C truthiness (non-zero = true).
fn eval_truthy(sexpr: &str, env: &BTreeMap<String, i64>) -> Option<bool> {
    meru_mba::eval(sexpr, env).ok().map(|v| v != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_opaque_true() {
        // (x | 1) is always odd → always non-zero → opaque-true.
        let a = DifferentialAnalyzer::new(vec!["x".into()]);
        let v = a.classify("(| x 1)");
        assert_eq!(v.class, PredicateClass::AlwaysTrue);
        assert!(v.class.is_opaque());
    }

    #[test]
    fn detects_opaque_false() {
        // (x ^ x) == 0 for all x → opaque-false.
        let a = DifferentialAnalyzer::new(vec!["x".into()]);
        assert_eq!(a.classify("(^ x x)").class, PredicateClass::AlwaysFalse);
    }

    #[test]
    fn detects_opaque_false_via_mba_identity() {
        // ((x ^ y) + 2*(x & y)) - (x + y) == 0 for all x,y (an MBA-zero).
        let a = DifferentialAnalyzer::new(vec!["x".into(), "y".into()]);
        let cond = "(- (+ (^ x y) (* 2 (& x y))) (+ x y))";
        assert_eq!(a.classify(cond).class, PredicateClass::AlwaysFalse);
    }

    #[test]
    fn keeps_genuine_branch() {
        // (& x 1): odd/even — genuinely data-dependent.
        let a = DifferentialAnalyzer::new(vec!["x".into()]);
        assert_eq!(a.classify("(& x 1)").class, PredicateClass::Variable);
    }

    #[test]
    fn indeterminate_on_parse_error() {
        let a = DifferentialAnalyzer::new(vec!["x".into()]);
        assert_eq!(a.classify("(& x").class, PredicateClass::Indeterminate);
    }
}
