//! Protector / packer / installer / obfuscator detection.
//!
//! Unlike the naive short-byte-signature scan (which fires on ordinary code),
//! every detection here is anchored to a *structural* fact — a section name, a
//! measured entropy, an import-table shape, or a metadata marker — and carries
//! an explicit list of the reasons that produced it. Detections are scored and
//! the strongest wins; when nothing structural matches, the verdict is `None`
//! (we never guess "VMProtect" from scattered `push/call` bytes).

use crate::pe::PeInfo;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ProtectionKind {
    None,
    Packer,
    Protector,
    Installer,
    Bundler,
    Obfuscator,
}

#[derive(Debug, Clone, Serialize)]
pub struct Detection {
    pub name: String,
    pub kind: ProtectionKind,
    /// 0.0 – 1.0.
    pub confidence: f32,
    pub reasons: Vec<String>,
}

/// (section-name substring, product name, kind, confidence).
const SECTION_SIGNATURES: &[(&str, &str, ProtectionKind, f32)] = &[
    (".vmp", "VMProtect", ProtectionKind::Protector, 0.9),
    (".themida", "Themida/WinLicense", ProtectionKind::Protector, 0.9),
    (".winlic", "Themida/WinLicense", ProtectionKind::Protector, 0.9),
    (".enigma", "Enigma Protector", ProtectionKind::Protector, 0.9),
    (".obsidium", "Obsidium", ProtectionKind::Protector, 0.9),
    (".aspack", "ASPack", ProtectionKind::Packer, 0.85),
    (".adata", "ASPack", ProtectionKind::Packer, 0.7),
    ("aspr", "ASProtect", ProtectionKind::Protector, 0.85),
    (".mpress", "MPRESS", ProtectionKind::Packer, 0.85),
    (".petite", "Petite", ProtectionKind::Packer, 0.85),
    (".nsp", "NsPack", ProtectionKind::Packer, 0.8),
    ("pec", "PECompact", ProtectionKind::Packer, 0.75),
    (".ndata", "Nullsoft NSIS (installer)", ProtectionKind::Installer, 0.85),
    (".sedata", "Inno Setup (installer)", ProtectionKind::Installer, 0.6),
];

/// ASCII markers → (product, kind, confidence). Scanned over the whole image.
const STRING_SIGNATURES: &[(&str, &str, ProtectionKind, f32)] = &[
    ("Nullsoft.NSIS", "Nullsoft NSIS (installer)", ProtectionKind::Installer, 0.97),
    ("NullsoftInst", "Nullsoft NSIS (installer)", ProtectionKind::Installer, 0.9),
    ("Inno Setup", "Inno Setup (installer)", ProtectionKind::Installer, 0.95),
    ("InstallShield", "InstallShield (installer)", ProtectionKind::Installer, 0.9),
    ("Costura", "Costura.Fody (.NET bundler)", ProtectionKind::Bundler, 0.9),
    ("ProcessedByFody", "Fody (.NET weaver)", ProtectionKind::Bundler, 0.7),
    ("ILMerge", "ILMerge (.NET bundler)", ProtectionKind::Bundler, 0.85),
    ("ConfuserEx", "ConfuserEx (.NET protector)", ProtectionKind::Obfuscator, 0.95),
    ("ConfusedByAttribute", "ConfuserEx (.NET protector)", ProtectionKind::Obfuscator, 0.9),
    (".NET Reactor", ".NET Reactor", ProtectionKind::Obfuscator, 0.95),
    ("NecroBit", ".NET Reactor", ProtectionKind::Obfuscator, 0.9),
    ("Eazfuscator", "Eazfuscator.NET", ProtectionKind::Obfuscator, 0.95),
    ("DotfuscatorAttribute", "Dotfuscator", ProtectionKind::Obfuscator, 0.9),
    ("SmartAssembly", "SmartAssembly", ProtectionKind::Obfuscator, 0.9),
    ("Babel", "Babel.NET", ProtectionKind::Obfuscator, 0.7),
    ("Agile.NET", "Agile.NET / CliSecure", ProtectionKind::Obfuscator, 0.85),
    ("CliSecure", "Agile.NET / CliSecure", ProtectionKind::Obfuscator, 0.85),
    ("VMProtect", "VMProtect", ProtectionKind::Protector, 0.8),
];

const HIGH_ENTROPY: f64 = 7.2;

/// Run all heuristics and return every distinct detection, strongest first.
pub fn detect(data: &[u8], pe: &PeInfo) -> Vec<Detection> {
    let mut out: Vec<Detection> = Vec::new();

    // 1) Section-name signatures (case-insensitive substring).
    for s in &pe.sections {
        let lname = s.name.to_ascii_lowercase();
        for (needle, product, kind, conf) in SECTION_SIGNATURES {
            if lname.contains(needle) {
                push(
                    &mut out,
                    product,
                    *kind,
                    *conf,
                    format!("section `{}` matches {product}", s.name),
                );
            }
        }
    }

    // 2) String markers over the whole image.
    for (needle, product, kind, conf) in STRING_SIGNATURES {
        if contains_ascii(data, needle.as_bytes()) {
            push(&mut out, product, *kind, *conf, format!("marker string \"{needle}\" present"));
        }
    }

    // 3) UPX: needs BOTH UPX0 and UPX1 sections (single one is not enough).
    let has_upx0 = pe.sections.iter().any(|s| s.name.eq_ignore_ascii_case("UPX0"));
    let has_upx1 = pe.sections.iter().any(|s| s.name.eq_ignore_ascii_case("UPX1"));
    if has_upx0 && has_upx1 {
        push(&mut out, "UPX", ProtectionKind::Packer, 0.95, "UPX0 + UPX1 sections present".into());
    }

    // 4) Entropy heuristic: a large high-entropy section is packed/encrypted.
    for s in &pe.sections {
        if s.raw_size >= 0x2000 && s.entropy >= HIGH_ENTROPY {
            let (kind, conf) = if pe.is_dotnet {
                (ProtectionKind::Obfuscator, 0.55)
            } else {
                (ProtectionKind::Packer, 0.55)
            };
            push(
                &mut out,
                if pe.is_dotnet { "encrypted/compressed managed body" } else { "high-entropy packed section" },
                kind,
                conf,
                format!("section `{}` entropy {:.2} ≥ {HIGH_ENTROPY}", s.name, s.entropy),
            );
        }
    }

    // 5) Import-table shape: a native PE with almost no imports but dynamic
    //    resolution is a classic packer stub.
    if !pe.is_dotnet {
        let dyn_resolve = pe
            .imports
            .iter()
            .any(|d| d.eq_ignore_ascii_case("kernel32.dll"))
            && pe.sections.iter().any(|s| s.entropy >= HIGH_ENTROPY);
        if pe.imports.len() <= 3 && dyn_resolve {
            push(
                &mut out,
                "packer stub (minimal imports)",
                ProtectionKind::Packer,
                0.5,
                format!("only {} imported DLL(s) + high-entropy section", pe.imports.len()),
            );
        }
    }

    // 6) .NET obfuscation shape: managed body with an unusually small/renamed
    //    metadata surface plus high-entropy code.
    if pe.is_dotnet {
        let text_hi = pe
            .sections
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(".text"))
            .map(|s| s.entropy)
            .unwrap_or(0.0)
            >= 7.0;
        if text_hi && !out.iter().any(|d| d.kind == ProtectionKind::Obfuscator && d.confidence >= 0.7) {
            push(
                &mut out,
                "obfuscated .NET assembly",
                ProtectionKind::Obfuscator,
                0.6,
                "managed .text entropy ≥ 7.0 (encrypted strings/IL)".into(),
            );
        }
    }

    // strongest first, then by name for stability.
    out.sort_by(|a, b| {
        b.confidence
            .partial_cmp(&a.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}

/// The single best label for a report headline.
pub fn best(dets: &[Detection]) -> Detection {
    dets.first().cloned().unwrap_or(Detection {
        name: "none".into(),
        kind: ProtectionKind::None,
        confidence: 0.0,
        reasons: vec!["no structural packer/protector indicators".into()],
    })
}

/// Merge a detection into `out`, keeping the highest confidence and unioning
/// reasons for a product already seen.
fn push(out: &mut Vec<Detection>, name: &str, kind: ProtectionKind, conf: f32, reason: String) {
    if let Some(d) = out.iter_mut().find(|d| d.name == name) {
        d.confidence = d.confidence.max(conf);
        if !d.reasons.contains(&reason) {
            d.reasons.push(reason);
        }
        return;
    }
    out.push(Detection { name: name.into(), kind, confidence: conf, reasons: vec![reason] });
}

/// Case-sensitive substring search over raw bytes.
fn contains_ascii(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    hay.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe::Section;

    fn pe_with(sections: Vec<Section>, dotnet: bool, imports: Vec<String>) -> PeInfo {
        PeInfo {
            machine: 0x14c,
            is_pe32_plus: false,
            is_dll: false,
            entry_point: 0,
            subsystem: 2,
            number_of_sections: sections.len() as u16,
            sections,
            imports,
            is_dotnet: dotnet,
            dotnet_streams: vec![],
            dotnet_resources: None,
            file_entropy: 6.0,
        }
    }
    fn sec(name: &str, entropy: f64, raw: u32) -> Section {
        Section {
            name: name.into(),
            virtual_size: raw,
            virtual_address: 0x1000,
            raw_size: raw,
            raw_ptr: 0x400,
            characteristics: 0,
            entropy,
        }
    }

    #[test]
    fn ordinary_code_is_not_flagged() {
        // normal .text/.rdata/.data, mid entropy, plenty of imports → None.
        let pe = pe_with(
            vec![sec(".text", 6.4, 0x8000), sec(".rdata", 5.1, 0x2000), sec(".data", 4.0, 0x1000)],
            false,
            vec!["kernel32.dll".into(), "user32.dll".into(), "gdi32.dll".into(), "advapi32.dll".into()],
        );
        let dets = detect(b"harmless bytes", &pe);
        assert_eq!(best(&dets).kind, ProtectionKind::None, "dets={dets:?}");
    }

    #[test]
    fn upx_requires_both_sections() {
        let only_one = pe_with(vec![sec("UPX0", 0.0, 0x1000)], false, vec![]);
        assert!(!detect(b"", &only_one).iter().any(|d| d.name == "UPX"));
        let both = pe_with(vec![sec("UPX0", 0.0, 0x1000), sec("UPX1", 7.9, 0x8000)], false, vec![]);
        assert!(detect(b"", &both).iter().any(|d| d.name == "UPX"));
    }

    #[test]
    fn nsis_section_and_marker() {
        let pe = pe_with(vec![sec(".ndata", 0.0, 0), sec(".text", 6.4, 0x4000)], false, vec![]);
        let dets = detect(b"....Nullsoft.NSIS.exehead....", &pe);
        let b = best(&dets);
        assert_eq!(b.kind, ProtectionKind::Installer);
        assert!(b.confidence >= 0.9);
    }

    #[test]
    fn dotnet_high_entropy_text_is_obfuscator() {
        let pe = pe_with(vec![sec(".text", 7.9, 0x100000)], true, vec![]);
        let dets = detect(b"", &pe);
        assert!(dets.iter().any(|d| d.kind == ProtectionKind::Obfuscator));
    }
}
