//! Hypothesizer trait: the abstraction over LLM backends.
//!
//! A hypothesizer takes a context (an obfuscated expression, a handler's
//! bytecode, …) and returns a *hypothesis* — a candidate simplification or
//! semantic tag. Hypotheses are never trusted directly; they always pass
//! through a soundness gate (SMT / sampling verifier).

/// A hypothesis returned by an LLM or stub backend.
#[derive(Debug, Clone)]
pub struct Hypothesis {
    /// The candidate output (S-expression for MBA, JSON tag for handlers, …).
    pub content: String,
    /// Model-reported confidence, 0.0–1.0 (0.0 when unavailable / stub).
    pub confidence: f64,
    /// Whether this came from a cache hit rather than a live inference.
    pub cached: bool,
}

/// Backend-agnostic trait for hypothesis generation.
///
/// Implementations: [`super::LlamaCppClient`] (real local LLM via llama.cpp
/// OpenAI-compatible HTTP API), [`NullHypothesizer`] (always returns `None` —
/// the pipeline degrades to pure e-graph without AI).
pub trait Hypothesizer: Send + Sync {
    /// Ask the backend to simplify an MBA S-expression.
    /// Returns `None` when the backend is unavailable or declines.
    fn simplify_expr(&self, sexpr: &str) -> Option<Hypothesis>;

    /// Ask the backend to classify a VM handler from its bytecode.
    /// Returns `None` when unavailable.
    fn classify_handler(&self, bytecode: &[u8]) -> Option<Hypothesis>;

    /// Ask the backend to explain / rename a decompiled IL method.
    /// Returns `None` when unavailable.
    fn explain_method(&self, il_text: &str) -> Option<Hypothesis>;

    /// Whether the backend is currently reachable / loaded.
    fn is_available(&self) -> bool;

    /// Human-readable backend name (for logging / GUI).
    fn backend_name(&self) -> &str;
}

/// Null hypothesizer: always returns `None`. The neuro-symbolic pipeline
/// degrades to pure e-graph + sampling verifier — exactly the pre-AI baseline.
pub struct NullHypothesizer;

impl Hypothesizer for NullHypothesizer {
    fn simplify_expr(&self, _sexpr: &str) -> Option<Hypothesis> {
        None
    }
    fn classify_handler(&self, _bytecode: &[u8]) -> Option<Hypothesis> {
        None
    }
    fn explain_method(&self, _il_text: &str) -> Option<Hypothesis> {
        None
    }
    fn is_available(&self) -> bool {
        false
    }
    fn backend_name(&self) -> &str {
        "null"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_hypothesizer_returns_none() {
        let h = NullHypothesizer;
        assert!(!h.is_available());
        assert!(h.simplify_expr("(+ x y)").is_none());
        assert!(h.classify_handler(&[0x90]).is_none());
        assert!(h.explain_method("ldarg.0").is_none());
        assert_eq!(h.backend_name(), "null");
    }
}
