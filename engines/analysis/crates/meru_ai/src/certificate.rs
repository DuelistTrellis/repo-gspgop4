//! Verified re-emit equivalence certificate (INNOVATIONS-NEXTGEN §7). Every
//! deobfuscation this tool ships should be *checkable*, not trusted. A
//! certificate is a small, self-contained JSON record that lets anyone re-run
//! the equivalence check on the two artifacts (original recovered semantics vs.
//! the clean re-emitted form) without re-running the whole pipeline:
//!
//! ```json
//! {
//!   "original":   "(+ (^ a b) (* 2 (& a b)))",
//!   "recovered":  "(+ a b)",
//!   "verifier":   "sampling",
//!   "samples":    1024,
//!   "verdict":    "Proved",
//!   "digest":     "sha256:…"        // binds the record; tamper-evident
//! }
//! ```
//!
//! The digest is over the canonical (original, recovered, verifier, samples,
//! verdict) tuple, so editing any field invalidates it. A certificate is only
//! issued when the gate returns [`SmtVerdict::Proved`]; a disproved or unknown
//! result yields a certificate with that verdict recorded honestly — never a
//! forged "Proved".

use crate::smt::{SmtVerdict, SmtVerifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A machine-checkable equivalence certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivCertificate {
    /// Original (obfuscated / recovered-from-VM) semantics, as an S-expression.
    pub original: String,
    /// The clean form actually emitted.
    pub recovered: String,
    /// Which gate produced the verdict (`"sampling"`, `"z3"`, …).
    pub verifier: String,
    /// Sample / proof budget used.
    pub samples: usize,
    /// The verdict, stringified (`"Proved"` / `"Disproved"` / `"Unknown"`).
    pub verdict: String,
    /// `sha256:<hex>` digest binding the fields above.
    pub digest: String,
}

impl EquivCertificate {
    /// Issue a certificate by running `verifier` on the pair. The verdict is
    /// recorded faithfully whatever it is.
    pub fn issue(
        original: &str,
        recovered: &str,
        verifier: &dyn SmtVerifier,
        samples: usize,
    ) -> Self {
        let verdict = verifier.check_equiv(original, recovered);
        let verdict_str = verdict_str(verdict);
        let digest = Self::compute_digest(
            original,
            recovered,
            verifier.verifier_name(),
            samples,
            &verdict_str,
        );
        EquivCertificate {
            original: original.to_string(),
            recovered: recovered.to_string(),
            verifier: verifier.verifier_name().to_string(),
            samples,
            verdict: verdict_str,
            digest,
        }
    }

    /// True iff this certificate attests a proved equivalence.
    pub fn is_proved(&self) -> bool {
        self.verdict == "Proved"
    }

    /// Re-check the digest binds the current field values (tamper detection).
    pub fn digest_valid(&self) -> bool {
        let expect = Self::compute_digest(
            &self.original,
            &self.recovered,
            &self.verifier,
            self.samples,
            &self.verdict,
        );
        expect == self.digest
    }

    /// Serialize to pretty JSON for embedding alongside the `*.deobf.dll`.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }

    fn compute_digest(
        original: &str,
        recovered: &str,
        verifier: &str,
        samples: usize,
        verdict: &str,
    ) -> String {
        let mut h = Sha256::new();
        // Length-prefixed fields → unambiguous, no separator-injection.
        for field in [original, recovered, verifier, verdict] {
            h.update((field.len() as u64).to_le_bytes());
            h.update(field.as_bytes());
        }
        h.update((samples as u64).to_le_bytes());
        format!("sha256:{:x}", h.finalize())
    }
}

fn verdict_str(v: SmtVerdict) -> String {
    match v {
        SmtVerdict::Proved => "Proved",
        SmtVerdict::Disproved => "Disproved",
        SmtVerdict::Unknown => "Unknown",
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smt::SamplingVerifier;

    #[test]
    fn issues_proved_certificate_for_identity() {
        let v = SamplingVerifier::new(1024);
        let cert = EquivCertificate::issue(
            "(+ (^ x y) (* 2 (& x y)))",
            "(+ x y)",
            &v,
            1024,
        );
        assert!(cert.is_proved());
        assert!(cert.digest_valid());
        assert_eq!(cert.verifier, "sampling");
    }

    #[test]
    fn records_disproof_honestly() {
        let v = SamplingVerifier::new(1024);
        let cert = EquivCertificate::issue("(+ x y)", "(^ x y)", &v, 1024);
        assert!(!cert.is_proved());
        assert_eq!(cert.verdict, "Disproved");
        assert!(cert.digest_valid());
    }

    #[test]
    fn tampering_invalidates_digest() {
        let v = SamplingVerifier::new(256);
        let mut cert = EquivCertificate::issue("(+ x y)", "(+ x y)", &v, 256);
        // Forge a Proved verdict on an unproved pair.
        cert.recovered = "(^ x y)".to_string();
        assert!(!cert.digest_valid());
    }

    #[test]
    fn json_round_trip() {
        let v = SamplingVerifier::new(256);
        let cert = EquivCertificate::issue("(^ x x)", "0", &v, 256);
        let json = cert.to_json();
        let back: EquivCertificate = serde_json::from_str(&json).unwrap();
        assert_eq!(cert, back);
        assert!(back.digest_valid());
    }
}
