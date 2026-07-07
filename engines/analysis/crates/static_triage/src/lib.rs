//! `static_triage` — a fully cross-platform static analysis stage.
//!
//! It runs everywhere the host workspace builds (Linux/macOS/Windows, and CI),
//! with no external tools, and answers the questions the one-click pipeline asks
//! *before* any dynamic stage: what is this file, is it packed/protected/
//! obfuscated, and what is it wrapping?
//!
//!   * [`pe`] — bounds-checked PE/PE32+ parse (sections + entropy, imports,
//!     .NET metadata streams).
//!   * [`protector`] — structural packer/protector/obfuscator heuristics
//!     (section-anchored + entropy + import-shape), never short-byte guesses.
//!   * [`container`] — NSIS / Inno / SFX / Costura recognition and payload
//!     enumeration.
//!
//! The [`TriageEngine`] registers under the `triage` name so the orchestrator
//! can slot it into the default pipeline; [`triage_file`] is the headless entry
//! point used by the `meru-scan` CLI.

pub mod container;
pub mod entropy;
pub mod pe;
pub mod protector;
pub mod unwrap;

use container::{ContainerInfo, ContainerKind};
use meru_abi::{ArtifactKind, EngineInfo, Ring, Stage};
use meru_core::engine::{Engine, StageCtx};
use protector::{Detection, ProtectionKind};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Maximum recursion depth for provenance unwrapping (root = 0).
const MAX_UNWRAP_DEPTH: usize = 3;
/// Maximum number of embedded children carried per node (bounds report size).
const MAX_CHILDREN: usize = 256;

/// Register the static-triage engine (adds the `triage` stage).
pub fn register(core: &meru_core::Core) {
    core.register_engine(Arc::new(TriageEngine));
}

#[derive(Debug, Clone, Serialize)]
pub struct TriageReport {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    /// "native PE" | "managed .NET assembly" | "unknown/non-PE".
    pub kind: String,
    pub file_entropy: f64,
    pub pe: Option<pe::PeInfo>,
    pub protection: Detection,
    pub all_detections: Vec<Detection>,
    pub container: ContainerInfo,
    /// How this node was obtained from its parent (root = "root file").
    pub origin: String,
    /// Multi-signal protection score 0–100 (analysis-worthiness, NOT maliciousness).
    pub protection_score: u32,
    /// Human tier + classification, e.g. "[elevated] managed .NET; Obfuscator: …".
    pub assessment: String,
    /// Recursively unwrapped embedded payloads (Costura assemblies, …).
    pub embedded: Vec<TriageReport>,
}

impl TriageReport {
    /// One-line human headline for logs / summary tables.
    pub fn headline(&self) -> String {
        let prot = if self.protection.kind == ProtectionKind::None {
            "no packer/protector".to_string()
        } else {
            format!("{} ({:?}, {:.0}%)", self.protection.name, self.protection.kind, self.protection.confidence * 100.0)
        };
        let cont = match self.container.kind {
            ContainerKind::None => String::new(),
            k => format!(" | container: {k:?}"),
        };
        let emb = if self.embedded.is_empty() {
            String::new()
        } else {
            format!(" | unwrapped: {}", self.embedded.len())
        };
        format!("{} | {}{}{} | score {}/100", self.kind, prot, cont, emb, self.protection_score)
    }

    /// Total number of nodes in the provenance tree, including this one.
    pub fn node_count(&self) -> usize {
        1 + self.embedded.iter().map(|c| c.node_count()).sum::<usize>()
    }
}

/// Triage raw bytes already in memory (no filesystem access).
pub fn triage_bytes(path: &str, data: &[u8]) -> TriageReport {
    triage_inner(path, data, "root file", 0)
}

fn triage_inner(path: &str, data: &[u8], origin: &str, depth: usize) -> TriageReport {
    let sha256 = {
        let mut h = Sha256::new();
        h.update(data);
        format!("{:x}", h.finalize())
    };
    let pe = pe::parse(data);
    let kind = match &pe {
        Some(p) if p.is_dotnet => "managed .NET assembly",
        Some(_) => "native PE",
        None => "unknown/non-PE",
    }
    .to_string();
    let file_entropy = pe.as_ref().map(|p| p.file_entropy).unwrap_or_else(|| entropy::shannon(data));
    let all_detections = match &pe {
        Some(p) => protector::detect(data, p),
        None => Vec::new(),
    };
    let protection = protector::best(&all_detections);
    let container = container::inspect(data);

    // Recursive provenance unwrapping: carve embedded assemblies (Costura/Fody)
    // and triage each, depth- and count-bounded.
    let mut embedded = Vec::new();
    if depth < MAX_UNWRAP_DEPTH {
        if let Some(p) = &pe {
            if p.is_dotnet {
                for c in unwrap::carve_dotnet_resources(data, p) {
                    if embedded.len() >= MAX_CHILDREN {
                        break;
                    }
                    let child_path = format!("{path}!{}", c.source);
                    embedded.push(triage_inner(&child_path, &c.data, &c.source, depth + 1));
                }
            }
        }
    }

    let (protection_score, assessment) = score(&kind, file_entropy, &protection, &container, embedded.len());
    TriageReport {
        path: path.to_string(),
        size: data.len() as u64,
        sha256,
        kind,
        file_entropy,
        pe,
        protection,
        all_detections,
        container,
        origin: origin.to_string(),
        protection_score,
        assessment,
        embedded,
    }
}

/// Fuse multiple weak signals (protection kind + confidence, section/file
/// entropy, container, embedded payloads) into a calibrated 0–100 score plus a
/// human classification tier. This replaces the old blanket "suspicious (low)"
/// verdict that fired identically on every managed file.
fn score(kind: &str, entropy: f64, prot: &Detection, container: &ContainerInfo, embedded: usize) -> (u32, String) {
    let c = f64::from(prot.confidence).clamp(0.0, 1.0);
    let mut s: f64 = match prot.kind {
        ProtectionKind::Protector => 60.0 * c,
        ProtectionKind::Packer => 55.0 * c,
        ProtectionKind::Obfuscator => 40.0 * c,
        ProtectionKind::Bundler => 20.0 * c,
        ProtectionKind::Installer => 15.0 * c,
        ProtectionKind::None => 0.0,
    };
    if entropy >= 7.9 {
        s += 25.0;
    } else if entropy >= 7.5 {
        s += 15.0;
    } else if entropy >= 7.0 {
        s += 8.0;
    }
    if container.kind != ContainerKind::None {
        s += 10.0;
    }
    if embedded > 0 {
        s += 8.0;
    }
    let score = s.round().clamp(0.0, 100.0) as u32;
    let tier = match score {
        0..=14 => "minimal",
        15..=39 => "notable",
        40..=69 => "elevated",
        _ => "high",
    };

    let mut parts = vec![kind.to_string()];
    if prot.kind != ProtectionKind::None {
        parts.push(format!("{:?}: {}", prot.kind, prot.name));
    }
    if container.kind != ContainerKind::None {
        parts.push(format!("container {:?}", container.kind));
    }
    if embedded > 0 {
        parts.push(format!("{embedded} embedded payload(s)"));
    }
    if prot.kind == ProtectionKind::None && container.kind == ContainerKind::None && embedded == 0 {
        parts.push("no packer/protector/container".to_string());
    }
    (score, format!("[{tier}] {}", parts.join("; ")))
}

/// Triage a file on disk.
pub fn triage_file(path: &str) -> std::io::Result<TriageReport> {
    let data = std::fs::read(path)?;
    Ok(triage_bytes(path, &data))
}

/// Carve the directly-embedded payloads (Costura/Fody assemblies) out of an
/// in-memory image, returning their recovered bytes for extraction to disk.
pub fn carve_payloads(data: &[u8]) -> Vec<unwrap::Carved> {
    match pe::parse(data) {
        Some(p) if p.is_dotnet => unwrap::carve_dotnet_resources(data, &p),
        _ => Vec::new(),
    }
}

pub struct TriageEngine;

impl Engine for TriageEngine {
    fn name(&self) -> &str {
        "triage"
    }

    fn info(&self) -> EngineInfo {
        EngineInfo {
            name: "triage".into(),
            ring: Ring::User,
            capabilities: vec!["scan".into(), "protection".into(), "container".into()],
            available: true,
            detail: "cross-platform static triage: PE/entropy/imports/.NET + packer/protector + container".into(),
        }
    }

    fn run_stage(&self, ctx: &mut StageCtx, _stage: &Stage) -> Result<(), String> {
        let path = ctx.case.target_path.clone();
        let report = match triage_file(&path) {
            Ok(r) => r,
            Err(e) => {
                ctx.log(Ring::User, "triage", &format!("cannot read target '{path}': {e}"));
                return Ok(()); // best-effort; never aborts the pipeline
            }
        };

        ctx.case.config.insert("triage.kind".into(), report.kind.clone());
        ctx.case.config.insert("triage.protection".into(), report.protection.name.clone());
        ctx.case
            .config
            .insert("triage.protection_kind".into(), format!("{:?}", report.protection.kind));
        ctx.case
            .config
            .insert("triage.protection_confidence".into(), format!("{:.2}", report.protection.confidence));
        ctx.case
            .config
            .insert("triage.container".into(), format!("{:?}", report.container.kind));
        ctx.case.config.insert("triage.sha256".into(), report.sha256.clone());
        ctx.case
            .config
            .insert("triage.protection_score".into(), report.protection_score.to_string());
        ctx.case.config.insert("triage.assessment".into(), report.assessment.clone());
        ctx.case
            .config
            .insert("triage.unwrapped_payloads".into(), report.embedded.len().to_string());

        // fold container payload names into the loaded-modules trace so the
        // analysis stage / report can see what a wrapper is carrying.
        for name in &report.container.embedded {
            ctx.result.trace.loaded_modules.push(name.clone());
        }
        // fold recursively-unwrapped embedded payloads (Costura assemblies, …)
        // into the trace as well, with a sha for provenance.
        for child in &report.embedded {
            ctx.result
                .trace
                .loaded_modules
                .push(format!("{} ({}, sha256:{}…)", child.origin, child.kind, &child.sha256[..16.min(child.sha256.len())]));
        }

        if let Ok(json) = serde_json::to_vec_pretty(&report) {
            if let Ok(a) = ctx.store.put_bytes(&json, ArtifactKind::Report, "triage", None, 0) {
                ctx.result.artifacts.push(a);
            }
        }

        ctx.log(Ring::User, "triage", &report.headline());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_pe_is_unknown() {
        let r = triage_bytes("x", b"hello world, not a PE");
        assert_eq!(r.kind, "unknown/non-PE");
        assert_eq!(r.protection.kind, ProtectionKind::None);
        assert_eq!(r.container.kind, container::ContainerKind::None);
        assert_eq!(r.sha256.len(), 64);
    }

    #[test]
    fn headline_mentions_kind() {
        let r = triage_bytes("x", b"not a pe");
        assert!(r.headline().contains("unknown/non-PE"));
    }

    #[test]
    fn non_pe_scores_minimal_no_children() {
        let r = triage_bytes("x", b"just some bytes, definitely not a PE image");
        assert_eq!(r.protection_score, 0);
        assert!(r.assessment.starts_with("[minimal]"), "got: {}", r.assessment);
        assert!(r.embedded.is_empty());
        assert_eq!(r.node_count(), 1);
        assert_eq!(r.origin, "root file");
    }

    #[test]
    fn score_tiers_are_monotonic_in_protection() {
        use container::ContainerInfo;
        let clean = Detection { name: "n".into(), kind: ProtectionKind::None, confidence: 0.0, reasons: vec![] };
        let prot = Detection { name: "VMProtect".into(), kind: ProtectionKind::Protector, confidence: 0.9, reasons: vec![] };
        let empty = ContainerInfo { kind: ContainerKind::None, embedded: vec![], note: String::new() };
        let (s_clean, _) = score("native PE", 6.0, &clean, &empty, 0);
        let (s_prot, a_prot) = score("native PE", 6.0, &prot, &empty, 0);
        assert!(s_prot > s_clean);
        assert!(a_prot.contains("Protector"));
        assert!(a_prot.starts_with("[elevated]") || a_prot.starts_with("[high]"));
    }
}
