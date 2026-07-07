//! LLM-based VM handler classifier with heuristic fallback.
//!
//! Complements the sklearn/heuristic classifier in `engines/dragon/ml`. When a
//! local LLM is available, it tags a handler's semantics (VmPush, VmJmp, …) via
//! grammar-constrained JSON output; otherwise it falls back to a byte-level
//! heuristic mirroring the dragon engine's `_heuristic_classify`.

use crate::hypothesizer::Hypothesizer;

/// A semantic tag assigned to a VM handler.
#[derive(Debug, Clone, PartialEq)]
pub struct HandlerTag {
    /// The semantic opcode (e.g. "VmAdd", "VmJmp", "Unknown").
    pub op: String,
    /// Confidence 0.0–1.0.
    pub confidence: f64,
    /// How the tag was produced ("llm", "heuristic", or "ensemble").
    pub source: String,
    /// Coarse handler category (arithmetic/memory/bitwise/stack/control/
    /// comparison/conversion/unknown) — mirrors the dragon `HANDLER_CLASSES`
    /// taxonomy, filled in by the ensemble path.
    pub category: String,
}

/// Dragon-equivalent numeric features of a handler byte-block. Mirrors
/// `engines/dragon/ml/classifier.py::FeatureExtractor` so the Rust ensemble and
/// the Python sklearn model agree on the feature space.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Features {
    /// 16-bin histogram of the high nibble of each byte (normalised).
    pub opcode_histogram: [f64; 16],
    /// Shannon entropy of the byte distribution.
    pub entropy: f64,
    pub length: usize,
    pub unique_bytes: usize,
    pub xor_count: usize,
    pub shift_count: usize,
    pub call_count: usize,
    pub branch_count: usize,
    pub memory_access_count: usize,
    pub stack_ops_count: usize,
    pub arithmetic_ops_count: usize,
}

impl Features {
    /// Extract features from raw handler bytes (port of the dragon extractor).
    pub fn extract(bytes: &[u8]) -> Features {
        let mut f = Features::default();
        if bytes.is_empty() {
            return f;
        }
        let total = bytes.len() as f64;
        let mut counts = [0u32; 256];
        for &b in bytes {
            f.opcode_histogram[(b >> 4) as usize] += 1.0;
            counts[b as usize] += 1;
            match b {
                0x31 | 0x33 | 0x35 => f.xor_count += 1,
                0xC0 | 0xC1 | 0xD0..=0xD3 => f.shift_count += 1,
                0xE8 => f.call_count += 1,
                0x70..=0x7F | 0xE9 | 0xEB => f.branch_count += 1,
                0x88..=0x8B | 0x8D => f.memory_access_count += 1,
                0x50..=0x5F => f.stack_ops_count += 1,
                0x01 | 0x03 | 0x29 | 0x2B | 0xF7 => f.arithmetic_ops_count += 1,
                _ => {}
            }
        }
        for h in f.opcode_histogram.iter_mut() {
            *h /= total;
        }
        f.entropy = counts
            .iter()
            .filter(|&&n| n > 0)
            .map(|&n| {
                let p = n as f64 / total;
                -p * p.log2()
            })
            .sum();
        f.length = bytes.len();
        f.unique_bytes = counts.iter().filter(|&&n| n > 0).count();
        f
    }

    /// Feature-based category vote with a confidence proportional to how
    /// dominant the winning feature family is. This is the statistical arm of
    /// the ensemble (stands in for the sklearn RandomForest when the pickled
    /// model is not loaded).
    pub fn vote_category(&self) -> (String, f64) {
        let families: [(&str, usize); 6] = [
            ("arithmetic", self.arithmetic_ops_count),
            ("bitwise", self.xor_count + self.shift_count),
            ("memory", self.memory_access_count),
            ("stack", self.stack_ops_count),
            ("control", self.branch_count + self.call_count),
            ("comparison", 0),
        ];
        let total: usize = families.iter().map(|(_, n)| *n).sum();
        if total == 0 {
            return ("unknown".to_string(), 0.0);
        }
        let (name, best) = families.iter().max_by_key(|(_, n)| *n).unwrap();
        let confidence = *best as f64 / total as f64;
        (name.to_string(), confidence)
    }
}

/// Map a VM-semantic opcode tag to its coarse dragon category.
fn op_to_category(op: &str) -> &'static str {
    match op {
        "VmAdd" | "VmSub" | "VmMul" => "arithmetic",
        "VmXor" | "VmAnd" | "VmOr" | "VmShl" => "bitwise",
        "VmLoad" | "VmStore" => "memory",
        "VmPush" | "VmPop" => "stack",
        "VmCall" | "VmRet" | "VmJmp" | "VmJcc" | "VmNop" => "control",
        "VmCmp" => "comparison",
        _ => "unknown",
    }
}

/// Classifier that prefers the LLM but degrades to a heuristic.
pub struct LlmHandlerClassifier {
    hypothesizer: Box<dyn Hypothesizer>,
    /// Minimum LLM confidence below which we fall back to the heuristic.
    min_confidence: f64,
}

impl LlmHandlerClassifier {
    pub fn new(hypothesizer: Box<dyn Hypothesizer>) -> Self {
        LlmHandlerClassifier { hypothesizer, min_confidence: 0.5 }
    }

    pub fn with_min_confidence(mut self, c: f64) -> Self {
        self.min_confidence = c;
        self
    }

    /// Classify a single handler from its bytecode.
    pub fn classify(&self, bytecode: &[u8]) -> HandlerTag {
        if let Some(hyp) = self.hypothesizer.classify_handler(bytecode) {
            if let Some(tag) = Self::parse_json(&hyp.content) {
                if tag.confidence >= self.min_confidence && tag.op != "Unknown" {
                    return tag;
                }
            }
        }
        Self::heuristic(bytecode)
    }

    /// Ensemble classification: fuse the LLM tag, the byte-level heuristic, and
    /// the dragon-style feature vote. Independent signals that agree *raise*
    /// confidence; disagreement lowers it. The op is taken from the strongest
    /// available semantic source (LLM > heuristic); the category is corroborated
    /// by the feature vote.
    pub fn classify_ensemble(&self, bytecode: &[u8]) -> HandlerTag {
        let features = Features::extract(bytecode);
        let (feat_cat, feat_conf) = features.vote_category();

        // Semantic op: prefer a confident, non-Unknown LLM tag; else heuristic.
        let (op, base_conf, source) = self
            .hypothesizer
            .classify_handler(bytecode)
            .and_then(|h| Self::parse_json(&h.content))
            .filter(|t| t.confidence >= self.min_confidence && t.op != "Unknown")
            .map(|t| (t.op, t.confidence, "llm"))
            .unwrap_or_else(|| {
                let h = Self::heuristic(bytecode);
                (h.op, h.confidence, "heuristic")
            });

        let op_cat = op_to_category(&op);
        // Agreement bonus when the semantic category matches the feature vote.
        let confidence = if op_cat != "unknown" && op_cat == feat_cat {
            (base_conf + 0.3 * feat_conf).min(1.0)
        } else if op_cat == "unknown" {
            feat_conf * 0.5
        } else {
            base_conf * 0.85
        };

        HandlerTag {
            op,
            confidence,
            source: format!("ensemble+{source}"),
            category: if op_cat != "unknown" { op_cat.into() } else { feat_cat },
        }
    }

    /// Parse the grammar-constrained JSON `{"op":"...","confidence":N}`.
    fn parse_json(content: &str) -> Option<HandlerTag> {
        let v: serde_json::Value = serde_json::from_str(content).ok()?;
        let op = v.get("op")?.as_str()?.to_string();
        let confidence = v.get("confidence")?.as_f64().unwrap_or(0.0);
        let category = op_to_category(&op).to_string();
        Some(HandlerTag { op, confidence, source: "llm".into(), category })
    }

    /// Byte-level heuristic (mirrors dragon `_heuristic_classify`, mapped to
    /// VM-semantic opcodes).
    fn heuristic(bytecode: &[u8]) -> HandlerTag {
        let op = match bytecode.first().copied() {
            None => "Unknown",
            Some(b) => match b {
                0x01 | 0x03 => "VmAdd",
                0x29 | 0x2B => "VmSub",
                0xF7 | 0x69 | 0x6B => "VmMul",
                0x31 | 0x33 => "VmXor",
                0x21 | 0x23 => "VmAnd",
                0x09 | 0x0B => "VmOr",
                0xC0 | 0xC1 | 0xD0 | 0xD1 | 0xD2 | 0xD3 => "VmShl",
                0x50..=0x57 => "VmPush",
                0x58..=0x5F => "VmPop",
                0x88..=0x8B => "VmLoad",
                0xC7 | 0xA1 | 0xA3 => "VmStore",
                0xE8 => "VmCall",
                0xC3 | 0xC2 => "VmRet",
                0xE9 | 0xEB => "VmJmp",
                0x70..=0x7F => "VmJcc",
                0x38..=0x3D => "VmCmp",
                0x90 => "VmNop",
                _ => "Unknown",
            },
        };
        HandlerTag {
            op: op.into(),
            confidence: 0.4,
            source: "heuristic".into(),
            category: op_to_category(op).into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hypothesizer::{Hypothesis, NullHypothesizer};

    #[test]
    fn heuristic_classifies_push() {
        let c = LlmHandlerClassifier::new(Box::new(NullHypothesizer));
        let tag = c.classify(&[0x50]);
        assert_eq!(tag.op, "VmPush");
        assert_eq!(tag.source, "heuristic");
    }

    #[test]
    fn heuristic_classifies_xor() {
        let c = LlmHandlerClassifier::new(Box::new(NullHypothesizer));
        assert_eq!(c.classify(&[0x31, 0xC0]).op, "VmXor");
    }

    #[test]
    fn heuristic_unknown_on_empty() {
        let c = LlmHandlerClassifier::new(Box::new(NullHypothesizer));
        assert_eq!(c.classify(&[]).op, "Unknown");
    }

    struct FixedLlm(String);
    impl Hypothesizer for FixedLlm {
        fn simplify_expr(&self, _s: &str) -> Option<Hypothesis> { None }
        fn classify_handler(&self, _b: &[u8]) -> Option<Hypothesis> {
            Some(Hypothesis { content: self.0.clone(), confidence: 1.0, cached: false })
        }
        fn explain_method(&self, _s: &str) -> Option<Hypothesis> { None }
        fn is_available(&self) -> bool { true }
        fn backend_name(&self) -> &str { "fixed" }
    }

    #[test]
    fn llm_tag_used_when_confident() {
        let c = LlmHandlerClassifier::new(Box::new(FixedLlm(
            r#"{"op":"VmJmp","confidence":0.95}"#.into(),
        )));
        let tag = c.classify(&[0x00]);
        assert_eq!(tag.op, "VmJmp");
        assert_eq!(tag.source, "llm");
    }

    #[test]
    fn llm_low_confidence_falls_back_to_heuristic() {
        let c = LlmHandlerClassifier::new(Box::new(FixedLlm(
            r#"{"op":"VmJmp","confidence":0.1}"#.into(),
        )));
        // byte 0x50 → heuristic VmPush; LLM confidence too low.
        let tag = c.classify(&[0x50]);
        assert_eq!(tag.op, "VmPush");
        assert_eq!(tag.source, "heuristic");
    }

    #[test]
    fn features_extract_counts_families() {
        // Two stack pushes + one add.
        let f = Features::extract(&[0x50, 0x51, 0x01]);
        assert_eq!(f.stack_ops_count, 2);
        assert_eq!(f.arithmetic_ops_count, 1);
        assert_eq!(f.length, 3);
        assert!(f.entropy > 0.0);
    }

    #[test]
    fn feature_vote_picks_dominant_family() {
        // Mostly memory-move opcodes.
        let (cat, conf) = Features::extract(&[0x89, 0x8B, 0x8A, 0x01]).vote_category();
        assert_eq!(cat, "memory");
        assert!(conf > 0.5, "conf was {conf}");
    }

    #[test]
    fn feature_vote_unknown_on_no_signal() {
        let (cat, conf) = Features::extract(&[0x90, 0x90]).vote_category();
        assert_eq!(cat, "unknown");
        assert_eq!(conf, 0.0);
    }

    #[test]
    fn ensemble_agreement_boosts_confidence() {
        // LLM says VmXor (bitwise); bytes are all bitwise ops → categories agree,
        // so ensemble confidence should exceed the raw heuristic 0.4.
        let c = LlmHandlerClassifier::new(Box::new(FixedLlm(
            r#"{"op":"VmXor","confidence":0.6}"#.into(),
        )));
        let tag = c.classify_ensemble(&[0x31, 0x33, 0xC1]);
        assert_eq!(tag.op, "VmXor");
        assert_eq!(tag.category, "bitwise");
        assert!(tag.source.starts_with("ensemble"));
        assert!(tag.confidence > 0.6, "confidence was {}", tag.confidence);
    }

    #[test]
    fn ensemble_without_llm_uses_heuristic_and_features() {
        let c = LlmHandlerClassifier::new(Box::new(NullHypothesizer));
        let tag = c.classify_ensemble(&[0x50, 0x51, 0x52]);
        assert_eq!(tag.op, "VmPush");
        assert_eq!(tag.category, "stack");
        assert_eq!(tag.source, "ensemble+heuristic");
    }
}
