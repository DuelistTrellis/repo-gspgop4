//! `provenance_core` — the recursive provenance orchestrator (Masterplan v6.0,
//! phase D3: "the brain").
//!
//! Protected samples are rarely a single layer: a dropper carries a packed PE,
//! which carries a .NET assembly, which embeds a compressed resource, and so on.
//! The orchestrator repeatedly *peels* every artifact — feeding each new layer
//! back into the analysis loop — until nothing new is produced (a fixpoint), all
//! under hard **resource budgets** (depth / node-count / wall-clock) and
//! **anti-evasion** guards (content-hash dedup so an artifact that re-emits
//! itself, or an A→B→A cycle, cannot spin forever).
//!
//! The loop itself is engine-agnostic: callers supply an [`Unwrapper`] that turns
//! one layer's bytes into zero or more child layers. This crate ships a
//! dependency-free [`SignatureUnwrapper`] that recognises embedded PE / ZIP /
//! GZIP payloads at non-zero offsets, and a platform [`register`] adapter that
//! exposes the loop as the `provenance` engine (op `unwrap`).

use meru_abi::ArtifactKind;
use serde::Serialize;
use std::collections::HashSet;
use std::time::Instant;

mod engine;
pub use engine::{register, ProvenanceEngine};

// Masterplan v8.0 Part 3 (D3): autonomous pipeline brain — phase-transition
// graph / strategy selection.
pub mod orchestrator;
// Masterplan v8.0 Part 5.1: agnostic-fuzzing synthetic-protector round-trip.
pub mod synth;

/// Hard limits that bound the recursion (D3: "resource budgets, timeout control").
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    /// Maximum layer depth below the seed (seed is depth 0).
    pub max_depth: usize,
    /// Maximum total nodes (including the seed) the tree may contain.
    pub max_nodes: usize,
    /// Wall-clock ceiling in milliseconds (0 = unlimited).
    pub max_millis: u64,
}

impl Default for Budget {
    fn default() -> Self {
        Budget { max_depth: 16, max_nodes: 4096, max_millis: 30_000 }
    }
}

/// Why the loop stopped, for reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// No new layers were produced — a true fixpoint.
    Fixpoint,
    /// `max_depth` would have been exceeded.
    DepthBudget,
    /// `max_nodes` reached.
    NodeBudget,
    /// `max_millis` elapsed.
    TimeBudget,
}

/// One layer in the provenance tree.
#[derive(Debug, Clone, Serialize)]
pub struct ProvNode {
    pub id: usize,
    pub parent: Option<usize>,
    pub depth: usize,
    /// Artifact kind of this layer.
    pub kind: ArtifactKind,
    /// Human label, e.g. "seed", "embedded PE @0x400".
    pub label: String,
    /// lowercase hex SHA-256 of the layer bytes (content id / dedup key).
    pub sha256: String,
    pub size: u64,
}

/// A produced child layer (before it is admitted into the tree).
#[derive(Debug, Clone)]
pub struct Layer {
    pub kind: ArtifactKind,
    pub label: String,
    pub data: Vec<u8>,
}

/// Turns one layer's bytes into its immediate child layers. Must be *pure*
/// (deterministic in its input) so the fixpoint and dedup guarantees hold.
pub trait Unwrapper {
    fn unwrap(&self, node: &ProvNode, data: &[u8]) -> Vec<Layer>;
}

/// The result of a provenance run: the full tree plus loop telemetry.
#[derive(Debug, Clone, Serialize)]
pub struct ProvenanceReport {
    pub nodes: Vec<ProvNode>,
    pub stop_reason: StopReason,
    /// Deepest layer reached.
    pub max_depth: usize,
    /// Layers suppressed because their content hash was already seen
    /// (anti-evasion: re-emission / cycles).
    pub dedup_hits: usize,
    pub elapsed_millis: u64,
}

impl ProvenanceReport {
    /// Render the tree as an indented ASCII outline (for logs / the GUI tree).
    pub fn ascii_tree(&self) -> String {
        let mut out = String::new();
        for n in &self.nodes {
            for _ in 0..n.depth {
                out.push_str("  ");
            }
            out.push_str(&format!(
                "{} [{:?}] {} ({} B, {}…)\n",
                n.id,
                n.kind,
                n.label,
                n.size,
                &n.sha256[..n.sha256.len().min(8)]
            ));
        }
        out
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".into())
    }
}

/// Drive the recursive provenance loop from a seed byte-string.
///
/// Breadth-first so shallow layers are always discovered before deeper ones,
/// which makes the depth/node budgets behave predictably. Every layer's content
/// hash is recorded; a layer whose hash was already admitted is dropped and
/// counted as a `dedup_hit` (this is what makes A→B→A cycles and self-emitting
/// packers terminate).
pub fn run_provenance_loop(
    seed_kind: ArtifactKind,
    seed_label: &str,
    seed: &[u8],
    unwrapper: &dyn Unwrapper,
    budget: Budget,
) -> ProvenanceReport {
    let started = Instant::now();
    let mut nodes: Vec<ProvNode> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut dedup_hits = 0usize;
    let mut max_depth = 0usize;
    let mut stop_reason = StopReason::Fixpoint;

    let seed_sha = sha256_hex(seed);
    seen.insert(seed_sha.clone());
    nodes.push(ProvNode {
        id: 0,
        parent: None,
        depth: 0,
        kind: seed_kind,
        label: seed_label.to_string(),
        sha256: seed_sha,
        size: seed.len() as u64,
    });

    // (node index, its bytes) work queue.
    let mut queue: Vec<(usize, Vec<u8>)> = vec![(0, seed.to_vec())];
    let mut head = 0usize;

    'outer: while head < queue.len() {
        let (idx, data) = {
            let (i, d) = &queue[head];
            (*i, d.clone())
        };
        head += 1;

        let depth = nodes[idx].depth;
        if depth >= budget.max_depth {
            // Do not expand beyond the depth ceiling, but keep draining siblings
            // already queued at shallower depths.
            stop_reason = StopReason::DepthBudget;
            continue;
        }

        let children = unwrapper.unwrap(&nodes[idx], &data);
        for child in children {
            if budget.max_millis != 0 && started.elapsed().as_millis() as u64 >= budget.max_millis {
                stop_reason = StopReason::TimeBudget;
                break 'outer;
            }
            let sha = sha256_hex(&child.data);
            if !seen.insert(sha.clone()) {
                dedup_hits += 1; // anti-evasion: already seen this exact content
                continue;
            }
            if nodes.len() >= budget.max_nodes {
                stop_reason = StopReason::NodeBudget;
                break 'outer;
            }
            let id = nodes.len();
            let cdepth = depth + 1;
            max_depth = max_depth.max(cdepth);
            nodes.push(ProvNode {
                id,
                parent: Some(idx),
                depth: cdepth,
                kind: child.kind,
                label: child.label,
                sha256: sha,
                size: child.data.len() as u64,
            });
            queue.push((id, child.data));
        }
    }

    ProvenanceReport {
        nodes,
        stop_reason,
        max_depth,
        dedup_hits,
        elapsed_millis: started.elapsed().as_millis() as u64,
    }
}

// ---------------------------------------------------------------------------
// SignatureUnwrapper — a concrete, dependency-free layer peeler.
// ---------------------------------------------------------------------------

/// Recognises payloads embedded at a *non-zero* offset inside a blob by magic
/// bytes: PE (`MZ`), ZIP (`PK\x03\x04`), GZIP (`\x1f\x8b`). Each hit becomes a
/// child layer spanning from the signature to the end of the parent (a
/// conservative slice — later engines refine the exact length).
///
/// Offset 0 is intentionally ignored: that is the parent itself, not an
/// embedded child, so we never manufacture an infinite `self → self` chain.
#[derive(Debug, Default, Clone)]
pub struct SignatureUnwrapper;

const SIGS: &[(&[u8], ArtifactKind, &str)] = &[
    (b"MZ", ArtifactKind::MappedImage, "embedded PE"),
    (b"PK\x03\x04", ArtifactKind::File, "embedded ZIP"),
    (b"\x1f\x8b", ArtifactKind::File, "embedded GZIP"),
];

impl Unwrapper for SignatureUnwrapper {
    fn unwrap(&self, _node: &ProvNode, data: &[u8]) -> Vec<Layer> {
        let mut out = Vec::new();
        for (magic, kind, name) in SIGS {
            // scan for the magic at any offset > 0
            let mut i = 1usize;
            while i + magic.len() <= data.len() {
                if &data[i..i + magic.len()] == *magic {
                    out.push(Layer {
                        kind: *kind,
                        label: format!("{name} @0x{i:x}"),
                        data: data[i..].to_vec(),
                    });
                    // one hit per signature kind keeps the tree readable; deeper
                    // instances surface as we recurse into this child.
                    break;
                }
                i += 1;
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// SHA-256 (dependency-free; mirrors meru_core::store's hashing).
// ---------------------------------------------------------------------------

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let d = h.finalize();
    let mut s = String::with_capacity(64);
    for b in d {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Minimal, self-contained SHA-256 (FIPS 180-4). Kept internal so the crate has
/// zero external crypto deps and produces ids comparable across host/target.
struct Sha256 {
    state: [u32; 8],
    len: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Sha256 {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                0x1f83d9ab, 0x5be0cd19,
            ],
            len: 0,
            buf: [0; 64],
            buf_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.len.wrapping_mul(8);
        let mut pad = [0u8; 72];
        pad[0] = 0x80;
        let pad_len = if self.buf_len < 56 { 56 - self.buf_len } else { 120 - self.buf_len };
        self.update_raw(&pad[..pad_len]);
        self.update_raw(&bit_len.to_be_bytes());
        let mut out = [0u8; 32];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    // like update but does not count toward the message length (used for padding)
    fn update_raw(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = self.state;
        for (&wi, &ki) in w.iter().zip(Self::K.iter()) {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ ((!v[4]) & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(ki)
                .wrapping_add(wi);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v[7] = v[6];
            v[6] = v[5];
            v[5] = v[4];
            v[4] = v[3].wrapping_add(t1);
            v[3] = v[2];
            v[2] = v[1];
            v[1] = v[0];
            v[0] = t1.wrapping_add(t2);
        }
        for (s, vv) in self.state.iter_mut().zip(v.iter()) {
            *s = s.wrapping_add(*vv);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Known-answer test pins the internal SHA-256 to the spec.
    #[test]
    fn sha256_known_answer() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    /// A synthetic "onion": each layer emits exactly one child until a base.
    struct Onion {
        layers: usize,
    }
    impl Unwrapper for Onion {
        fn unwrap(&self, node: &ProvNode, _data: &[u8]) -> Vec<Layer> {
            if node.depth >= self.layers {
                return vec![];
            }
            vec![Layer {
                kind: ArtifactKind::File,
                label: format!("layer {}", node.depth + 1),
                // content depends on depth so hashes differ per layer
                data: format!("layer-{}", node.depth + 1).into_bytes(),
            }]
        }
    }

    #[test]
    fn onion_reaches_fixpoint() {
        let r = run_provenance_loop(
            ArtifactKind::File,
            "seed",
            b"seed",
            &Onion { layers: 5 },
            Budget::default(),
        );
        assert_eq!(r.stop_reason, StopReason::Fixpoint);
        assert_eq!(r.max_depth, 5);
        assert_eq!(r.nodes.len(), 6); // seed + 5 layers
    }

    #[test]
    fn depth_budget_caps_recursion() {
        let r = run_provenance_loop(
            ArtifactKind::File,
            "seed",
            b"seed",
            &Onion { layers: 100 },
            Budget { max_depth: 3, ..Budget::default() },
        );
        assert_eq!(r.stop_reason, StopReason::DepthBudget);
        assert_eq!(r.max_depth, 3);
    }

    /// An adversarial unwrapper that always re-emits the SAME bytes: without the
    /// content-hash dedup this would never terminate.
    struct Quine;
    impl Unwrapper for Quine {
        fn unwrap(&self, _node: &ProvNode, _data: &[u8]) -> Vec<Layer> {
            vec![Layer { kind: ArtifactKind::File, label: "self".into(), data: b"loop".to_vec() }]
        }
    }

    #[test]
    fn quine_is_stopped_by_dedup() {
        let r = run_provenance_loop(
            ArtifactKind::File,
            "seed",
            b"loop", // same content the quine emits
            &Quine,
            Budget::default(),
        );
        // seed admitted; the single distinct child never re-admits.
        assert_eq!(r.stop_reason, StopReason::Fixpoint);
        assert!(r.dedup_hits >= 1);
        assert_eq!(r.nodes.len(), 1);
    }

    #[test]
    fn node_budget_enforced() {
        let r = run_provenance_loop(
            ArtifactKind::File,
            "seed",
            b"seed",
            &Onion { layers: 1000 },
            Budget { max_nodes: 4, max_depth: 10_000, ..Budget::default() },
        );
        assert_eq!(r.stop_reason, StopReason::NodeBudget);
        assert_eq!(r.nodes.len(), 4);
    }

    #[test]
    fn signature_unwrapper_finds_embedded_pe() {
        // a wrapper blob with an embedded PE at offset 8
        let mut blob = b"WRAPPER!".to_vec();
        blob.extend_from_slice(b"MZ\x90\x00 ...payload...");
        let r = run_provenance_loop(
            ArtifactKind::File,
            "dropper",
            &blob,
            &SignatureUnwrapper,
            Budget::default(),
        );
        assert!(r.nodes.iter().any(|n| n.label.starts_with("embedded PE")));
        let pe = r.nodes.iter().find(|n| n.label.starts_with("embedded PE")).unwrap();
        assert_eq!(pe.kind, ArtifactKind::MappedImage);
        assert_eq!(pe.depth, 1);
    }

    #[test]
    fn ascii_tree_renders() {
        let r = run_provenance_loop(
            ArtifactKind::File,
            "seed",
            b"seed",
            &Onion { layers: 2 },
            Budget::default(),
        );
        let t = r.ascii_tree();
        assert!(t.contains("seed"));
        assert!(t.contains("layer 1"));
        assert!(t.contains("layer 2"));
    }
}
