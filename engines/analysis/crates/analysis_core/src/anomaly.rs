//! Behavioural-anomaly heuristic — Masterplan v8.0 §4.2 ("Эвристика
//! Поведенческой Аномалии") and v7.0 anti-evasion, host-testable.
//!
//! When the orchestrator sees a sample behaving like an active protector or
//! malware — high memory entropy, self-modifying pages, erratic control flow —
//! it flips into "deep-dive" mode: full per-instruction Intel-PT logging. This
//! module computes the anomaly score from cheap observable signals and decides
//! whether to trigger the deep dive.

/// Signals gathered from a short observation window.
#[derive(Debug, Clone, Default)]
pub struct Signals {
    /// Shannon entropy of a representative memory sample, in bits/byte (0..8).
    pub entropy_bits: f64,
    /// Pages written and then executed (self-modification) in the window.
    pub self_modifying_pages: u32,
    /// Indirect/irregular control transfers (jmp reg, ret to non-call site).
    pub irregular_transfers: u32,
    /// Total control transfers in the window (denominator for the ratio).
    pub total_transfers: u32,
    /// Distinct RWX regions observed.
    pub rwx_regions: u32,
}

/// The verdict.
#[derive(Debug, Clone, PartialEq)]
pub struct AnomalyReport {
    pub score: f64,
    pub deep_dive: bool,
    pub reasons: Vec<&'static str>,
}

/// Shannon entropy (bits/byte) of a buffer — handy for callers building
/// [`Signals`] from a raw memory sample.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0u64; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut h = 0.0;
    for &c in freq.iter() {
        if c > 0 {
            let p = c as f64 / len;
            h -= p * p.log2();
        }
    }
    h
}

/// Weights and the trigger threshold. Tunable so the R&D loop can retune without
/// touching the scorer.
#[derive(Debug, Clone)]
pub struct Weights {
    pub entropy_hi: f64,      // bits/byte considered "packed/encrypted"
    pub w_entropy: f64,
    pub w_self_mod: f64,
    pub w_irregular: f64,
    pub w_rwx: f64,
    pub threshold: f64,
}

impl Default for Weights {
    fn default() -> Self {
        Weights {
            entropy_hi: 7.2,
            w_entropy: 0.4,
            w_self_mod: 0.3,
            w_irregular: 0.2,
            w_rwx: 0.1,
            threshold: 0.5,
        }
    }
}

/// Score the signals and decide whether to trigger deep-dive logging.
pub fn assess(s: &Signals, w: &Weights) -> AnomalyReport {
    let mut score = 0.0;
    let mut reasons = Vec::new();

    if s.entropy_bits >= w.entropy_hi {
        // Scale within [entropy_hi, 8.0].
        let frac = ((s.entropy_bits - w.entropy_hi) / (8.0 - w.entropy_hi)).clamp(0.0, 1.0);
        score += w.w_entropy * (0.5 + 0.5 * frac);
        reasons.push("high memory entropy (packed/encrypted)");
    }
    if s.self_modifying_pages > 0 {
        let frac = (s.self_modifying_pages as f64 / 8.0).clamp(0.0, 1.0);
        score += w.w_self_mod * (0.5 + 0.5 * frac);
        reasons.push("self-modifying code");
    }
    if s.total_transfers > 0 {
        let ratio = s.irregular_transfers as f64 / s.total_transfers as f64;
        if ratio >= 0.25 {
            score += w.w_irregular * ratio.clamp(0.0, 1.0);
            reasons.push("erratic control flow");
        }
    }
    if s.rwx_regions > 0 {
        score += w.w_rwx * (s.rwx_regions as f64 / 4.0).clamp(0.0, 1.0);
        reasons.push("RWX memory regions");
    }

    let score = score.clamp(0.0, 1.0);
    AnomalyReport { score, deep_dive: score >= w.threshold, reasons }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_of_uniform_bytes_is_max() {
        let data: Vec<u8> = (0..=255).collect();
        assert!((shannon_entropy(&data) - 8.0).abs() < 1e-9);
        assert_eq!(shannon_entropy(&[7u8; 100]), 0.0); // single symbol
    }

    #[test]
    fn benign_sample_does_not_trigger_deep_dive() {
        let s = Signals {
            entropy_bits: 5.0,
            self_modifying_pages: 0,
            irregular_transfers: 1,
            total_transfers: 100,
            rwx_regions: 0,
        };
        let rep = assess(&s, &Weights::default());
        assert!(!rep.deep_dive);
        assert!(rep.reasons.is_empty());
    }

    #[test]
    fn packer_like_sample_triggers_deep_dive() {
        let s = Signals {
            entropy_bits: 7.9,
            self_modifying_pages: 6,
            irregular_transfers: 40,
            total_transfers: 100,
            rwx_regions: 3,
        };
        let rep = assess(&s, &Weights::default());
        assert!(rep.deep_dive, "score={}", rep.score);
        assert!(rep.reasons.contains(&"self-modifying code"));
        assert!(rep.reasons.contains(&"high memory entropy (packed/encrypted)"));
    }

    #[test]
    fn self_modification_alone_is_a_strong_signal() {
        let s = Signals { self_modifying_pages: 8, ..Default::default() };
        let rep = assess(&s, &Weights::default());
        assert!(rep.reasons.contains(&"self-modifying code"));
    }
}
