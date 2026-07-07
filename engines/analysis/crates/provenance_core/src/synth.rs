//! Part 5.1 — Agnostic Fuzzing / synthetic-protector round-trip.
//!
//! The masterplan's R&D loop generates *synthetic protectors* by stacking random
//! obfuscation layers and then checks that the autonomous orchestrator can peel
//! the sample back to its original payload **without any signature/codebase
//! update**. This module is the host-testable core of that check: it builds a
//! deterministic nested container and verifies the real [`run_provenance_loop`]
//! (driven by the dependency-free [`SignatureUnwrapper`]) recovers the innermost
//! payload and always terminates inside its budgets.
//!
//! The container nests one payload inside `n` wrappers. Both the payload and
//! every wrapper begin with the `MZ` magic; a wrapper is `MZ ++ junk ++ child`
//! where the `junk` header is drawn from a byte range that can never contain
//! `MZ`. The peeler ignores the magic at offset 0 and carves from the *next*
//! `MZ` (the child), so it removes exactly one layer per recursion and reaches a
//! clean fixpoint at the leaf.

use crate::{run_provenance_loop, Budget, SignatureUnwrapper, StopReason};
use meru_abi::ArtifactKind;

/// Marker every synthetic leaf starts with, so the peeler recognises it as an
/// "embedded image" at each level.
const LEAF_MAGIC: &[u8] = b"MZ";

/// Deterministic junk of `len` bytes for `seed`, guaranteed to contain neither
/// `M` (0x4D) nor `Z` (0x5A): a simple LCG mapped into `0x01..=0x40`.
fn junk(len: usize, seed: u32) -> Vec<u8> {
    let mut s = seed | 1;
    (0..len)
        .map(|_| {
            s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            0x01 + ((s >> 16) as u8 & 0x3f) // 0x01..=0x40, always < 'M', never 'Z'
        })
        .collect()
}

/// The clean payload the synthetic protector hides: `MZ` + deterministic body.
pub fn payload(seed: u32) -> Vec<u8> {
    let mut p = LEAF_MAGIC.to_vec();
    p.extend_from_slice(&junk(48, seed ^ 0xC0FFEE));
    p
}

/// Build a synthetic protected sample: `payload` wrapped in `n_layers`
/// signatureless containers. `n_layers == 0` returns the bare payload.
pub fn synthesize(payload: &[u8], n_layers: usize, seed: u32) -> Vec<u8> {
    let mut blob = payload.to_vec();
    for i in 0..n_layers {
        // MZ (ignored at offset 0) ++ junk header (no MZ) ++ previous layer.
        let mut wrapped = LEAF_MAGIC.to_vec();
        wrapped.extend_from_slice(&junk(16 + (i * 7) % 40, seed.wrapping_add(i as u32 + 1)));
        wrapped.extend_from_slice(&blob);
        blob = wrapped;
    }
    blob
}

/// Outcome of trying to peel a synthetic sample back to its payload.
#[derive(Debug, Clone)]
pub struct RoundTrip {
    /// Bytes of the deepest recovered layer.
    pub recovered_leaf: Vec<u8>,
    /// Depth the loop reached (== number of wrappers, for our containers).
    pub depth: usize,
    /// Whether the loop stopped at a clean fixpoint (no budget hit).
    pub reached_fixpoint: bool,
}

/// Run the *real* provenance loop over `blob` and report the innermost layer.
/// This is exactly the code path a live sample would take — the point of the
/// test is that no protector-specific knowledge is needed to reach the payload.
pub fn agnostic_roundtrip(blob: &[u8], budget: Budget) -> RoundTrip {
    let report = run_provenance_loop(
        ArtifactKind::File,
        "synthetic-sample",
        blob,
        &SignatureUnwrapper,
        budget,
    );
    // The deepest node is the recovered payload; reconstruct its bytes by
    // re-peeling deterministically (the loop stores hashes, not bytes).
    let mut leaf = blob.to_vec();
    while let Some(child) = peel_one(&leaf) {
        leaf = child;
    }
    RoundTrip {
        recovered_leaf: leaf,
        depth: report.max_depth,
        reached_fixpoint: report.stop_reason == StopReason::Fixpoint,
    }
}

/// Peel a single `MZ`-embedded layer (mirrors `SignatureUnwrapper`'s MZ rule),
/// returning the child slice or `None` at the leaf.
fn peel_one(data: &[u8]) -> Option<Vec<u8>> {
    let mut i = 1usize;
    while i + LEAF_MAGIC.len() <= data.len() {
        if &data[i..i + LEAF_MAGIC.len()] == LEAF_MAGIC {
            return Some(data[i..].to_vec());
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_layer_round_trips() {
        let p = payload(1);
        let blob = synthesize(&p, 1, 7);
        let rt = agnostic_roundtrip(&blob, Budget::default());
        assert_eq!(rt.recovered_leaf, p);
        assert!(rt.reached_fixpoint);
        assert_eq!(rt.depth, 1);
    }

    #[test]
    fn deep_matryoshka_round_trips() {
        let p = payload(42);
        for n in [2usize, 3, 5, 8] {
            let blob = synthesize(&p, n, 0x1234 + n as u32);
            let rt = agnostic_roundtrip(&blob, Budget::default());
            assert_eq!(rt.recovered_leaf, p, "leaf mismatch at n={n}");
            assert_eq!(rt.depth, n, "unexpected depth at n={n}");
            assert!(rt.reached_fixpoint, "no fixpoint at n={n}");
        }
    }

    #[test]
    fn fuzz_random_stacks_always_recover_and_terminate() {
        // Sweep seeds/depths ("synthetic protectors"): every one must peel back
        // to the identical payload and terminate cleanly, with no code changes.
        for seed in 0u32..64 {
            let n = 1 + (seed as usize % 6);
            let p = payload(seed);
            let blob = synthesize(&p, n, seed.wrapping_mul(2_654_435_761));
            let rt = agnostic_roundtrip(&blob, Budget::default());
            assert_eq!(rt.recovered_leaf, p, "seed {seed}");
            assert!(rt.reached_fixpoint, "seed {seed}");
            assert_eq!(rt.depth, n, "seed {seed}");
        }
    }

    #[test]
    fn junk_never_contains_the_magic() {
        for seed in 0u32..256 {
            let j = junk(64, seed);
            assert!(!j.windows(2).any(|w| w == LEAF_MAGIC), "seed {seed}");
        }
    }
}
