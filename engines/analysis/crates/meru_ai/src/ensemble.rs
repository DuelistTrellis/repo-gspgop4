//! LLM ensemble hypothesizer (INNOVATIONS-NEXTGEN §8 / §10). A single LLM
//! sample hallucinates; several samples rarely hallucinate the *same* way. The
//! ensemble queries N member hypothesizers (different backends, temperatures or
//! seeds), then returns the **majority candidate** with a confidence equal to
//! the agreement fraction. This is still only a *proposal* — the downstream
//! e-graph/Z3/sampling gate remains the sole authority — but voting sharply cuts
//! the rate of plausible-but-wrong candidates the verifier has to reject,
//! raising throughput without weakening soundness.
//!
//! The ensemble is itself a [`Hypothesizer`], so it drops into any site that
//! takes one (handler synthesis, MBA simplification, method explanation) with
//! no other change.

use crate::hypothesizer::{Hypothesis, Hypothesizer};
use std::collections::BTreeMap;

/// Combines several hypothesizers by majority vote over their proposals.
pub struct EnsembleHypothesizer {
    members: Vec<Box<dyn Hypothesizer>>,
}

impl EnsembleHypothesizer {
    /// Build from member hypothesizers. An empty ensemble is inert (never
    /// available, proposes nothing) — callers degrade to pure e-graph.
    pub fn new(members: Vec<Box<dyn Hypothesizer>>) -> Self {
        EnsembleHypothesizer { members }
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// Poll every available member with `query`, tally identical proposals, and
    /// return the plurality winner. Confidence = winner_votes / total_votes, so
    /// unanimous agreement → 1.0, a lone dissenter lowers it. Ties break
    /// deterministically by lexicographically smallest content (reproducible).
    fn vote<F>(&self, query: F) -> Option<Hypothesis>
    where
        F: Fn(&dyn Hypothesizer) -> Option<Hypothesis>,
    {
        let mut tally: BTreeMap<String, u32> = BTreeMap::new();
        let mut total = 0u32;
        for m in &self.members {
            if !m.is_available() {
                continue;
            }
            if let Some(h) = query(m.as_ref()) {
                *tally.entry(h.content).or_insert(0) += 1;
                total += 1;
            }
        }
        if total == 0 {
            return None;
        }
        // Highest votes, then lexicographically smallest content on a tie.
        let (content, votes) = tally
            .into_iter()
            .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))?;
        Some(Hypothesis {
            content,
            confidence: votes as f64 / total as f64,
            cached: false,
        })
    }
}

impl Hypothesizer for EnsembleHypothesizer {
    fn simplify_expr(&self, prompt: &str) -> Option<Hypothesis> {
        self.vote(|m| m.simplify_expr(prompt))
    }

    fn classify_handler(&self, bytecode: &[u8]) -> Option<Hypothesis> {
        self.vote(|m| m.classify_handler(bytecode))
    }

    fn explain_method(&self, body: &str) -> Option<Hypothesis> {
        self.vote(|m| m.explain_method(body))
    }

    fn is_available(&self) -> bool {
        self.members.iter().any(|m| m.is_available())
    }

    fn backend_name(&self) -> &str {
        "ensemble"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A member that always proposes a fixed string (models one LLM sample).
    struct Fixed {
        content: &'static str,
        available: bool,
    }
    impl Hypothesizer for Fixed {
        fn simplify_expr(&self, _p: &str) -> Option<Hypothesis> {
            self.available.then(|| Hypothesis {
                content: self.content.to_string(),
                confidence: 0.5,
                cached: false,
            })
        }
        fn classify_handler(&self, _b: &[u8]) -> Option<Hypothesis> {
            None
        }
        fn explain_method(&self, _b: &str) -> Option<Hypothesis> {
            None
        }
        fn is_available(&self) -> bool {
            self.available
        }
        fn backend_name(&self) -> &str {
            "fixed"
        }
    }

    fn member(content: &'static str) -> Box<dyn Hypothesizer> {
        Box::new(Fixed { content, available: true })
    }

    #[test]
    fn majority_wins_and_sets_confidence() {
        // 2 of 3 agree on "(+ a b)".
        let e = EnsembleHypothesizer::new(vec![
            member("(+ a b)"),
            member("(+ a b)"),
            member("(^ a b)"),
        ]);
        let h = e.simplify_expr("prompt").expect("has winner");
        assert_eq!(h.content, "(+ a b)");
        assert!((h.confidence - 2.0 / 3.0).abs() < 1e-9);
    }

    #[test]
    fn unanimous_is_full_confidence() {
        let e = EnsembleHypothesizer::new(vec![member("(- a b)"), member("(- a b)")]);
        let h = e.simplify_expr("p").unwrap();
        assert_eq!(h.content, "(- a b)");
        assert!((h.confidence - 1.0).abs() < 1e-9);
    }

    #[test]
    fn unavailable_members_are_skipped() {
        let e = EnsembleHypothesizer::new(vec![
            Box::new(Fixed { content: "(& a b)", available: false }),
            member("(| a b)"),
        ]);
        let h = e.simplify_expr("p").unwrap();
        assert_eq!(h.content, "(| a b)");
        assert!((h.confidence - 1.0).abs() < 1e-9);
    }

    #[test]
    fn empty_or_all_unavailable_proposes_nothing() {
        let empty = EnsembleHypothesizer::new(vec![]);
        assert!(!empty.is_available());
        assert!(empty.simplify_expr("p").is_none());

        let dead = EnsembleHypothesizer::new(vec![Box::new(Fixed {
            content: "x",
            available: false,
        })]);
        assert!(!dead.is_available());
        assert!(dead.simplify_expr("p").is_none());
    }

    #[test]
    fn tie_breaks_deterministically() {
        // 1 vs 1 → lexicographically smallest content wins, reproducibly.
        let e = EnsembleHypothesizer::new(vec![member("(^ a b)"), member("(+ a b)")]);
        let h = e.simplify_expr("p").unwrap();
        assert_eq!(h.content, "(+ a b)");
    }
}
