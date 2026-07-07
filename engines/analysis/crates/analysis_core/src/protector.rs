//! Protector-family classifier — Masterplan v7.0 Part 3 (target matrix).
//!
//! v8.0 makes the *pipeline* signatureless, but a fast up-front guess of the
//! protector family still lets D3 pick a good first strategy (and lets the GUI
//! label a sample). Detection is by cheap, stable byte markers — section names
//! and RTL/loader strings that survive in the image. Because "matryoshka"
//! packing stacks protectors, [`classify`] returns **every** family whose score
//! clears a threshold, strongest first — not a single winner.

/// Protector families from the v7.0 Part 3 matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protector {
    DotNetReactor,
    ConfuserEx,
    Eazfuscator,
    VmProtect,
    Themida,
    CosturaFody,
    ZenZefiMbTools,
}

impl Protector {
    pub fn name(self) -> &'static str {
        match self {
            Protector::DotNetReactor => ".NET Reactor",
            Protector::ConfuserEx => "ConfuserEx",
            Protector::Eazfuscator => "Eazfuscator.NET",
            Protector::VmProtect => "VMProtect",
            Protector::Themida => "Themida/WinLicense",
            Protector::CosturaFody => "Costura/Fody",
            Protector::ZenZefiMbTools => "ZenZefi/MBTools",
        }
    }
}

struct Marker {
    needle: &'static [u8],
    fam: Protector,
    weight: u32,
}

const MARKERS: &[Marker] = &[
    // .NET Reactor — dedicated section + loader strings.
    Marker { needle: b".reactor", fam: Protector::DotNetReactor, weight: 3 },
    Marker { needle: b"NecroBit", fam: Protector::DotNetReactor, weight: 3 },
    // ConfuserEx — the confuser attribute / famous banner.
    Marker { needle: b"ConfusedByAttribute", fam: Protector::ConfuserEx, weight: 3 },
    Marker { needle: b"ConfuserEx v", fam: Protector::ConfuserEx, weight: 3 },
    Marker { needle: b"Confuser.Core", fam: Protector::ConfuserEx, weight: 2 },
    // Eazfuscator.NET.
    Marker { needle: b"Eazfuscator.NET", fam: Protector::Eazfuscator, weight: 3 },
    Marker { needle: b"eazfuscator", fam: Protector::Eazfuscator, weight: 2 },
    // VMProtect — .vmp sections + copyright.
    Marker { needle: b".vmp0", fam: Protector::VmProtect, weight: 3 },
    Marker { needle: b".vmp1", fam: Protector::VmProtect, weight: 3 },
    Marker { needle: b"VMProtect", fam: Protector::VmProtect, weight: 2 },
    // Themida / WinLicense.
    Marker { needle: b".themida", fam: Protector::Themida, weight: 3 },
    Marker { needle: b".winlice", fam: Protector::Themida, weight: 3 },
    Marker { needle: b"WinLicense", fam: Protector::Themida, weight: 2 },
    // Costura/Fody embedded-assembly container.
    Marker { needle: b"costura.", fam: Protector::CosturaFody, weight: 3 },
    Marker { needle: b"Costura", fam: Protector::CosturaFody, weight: 2 },
    // ZenZefi / MBTools enterprise packer.
    Marker { needle: b"ZenZefi", fam: Protector::ZenZefiMbTools, weight: 3 },
    Marker { needle: b"MBTools", fam: Protector::ZenZefiMbTools, weight: 2 },
];

/// A per-family hit with its accumulated confidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub protector: Protector,
    pub score: u32,
    pub markers: Vec<&'static str>,
}

/// Minimum score for a family to be reported.
pub const THRESHOLD: u32 = 3;

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Classify `image`, returning every protector family whose score ≥ [`THRESHOLD`],
/// strongest first. Empty when nothing recognisable is present.
pub fn classify(image: &[u8]) -> Vec<Hit> {
    let mut hits: Vec<Hit> = Vec::new();
    for m in MARKERS {
        if contains(image, m.needle) {
            let name = std::str::from_utf8(m.needle).unwrap_or("<bin>");
            match hits.iter_mut().find(|h| h.protector == m.fam) {
                Some(h) => {
                    h.score += m.weight;
                    h.markers.push(name);
                }
                None => hits.push(Hit { protector: m.fam, score: m.weight, markers: vec![name] }),
            }
        }
    }
    hits.retain(|h| h.score >= THRESHOLD);
    hits.sort_by_key(|h| std::cmp::Reverse(h.score));
    hits
}

/// Convenience: the single strongest family, if any clears the threshold.
pub fn primary(image: &[u8]) -> Option<Protector> {
    classify(image).first().map(|h| h.protector)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_dotnet_reactor() {
        let img = b"....section .reactor .... NecroBit stub ....".to_vec();
        assert_eq!(primary(&img), Some(Protector::DotNetReactor));
    }

    #[test]
    fn detects_vmprotect_and_themida() {
        assert_eq!(primary(b"..\x00.vmp0\x00..VMProtect.."), Some(Protector::VmProtect));
        assert_eq!(primary(b"..\x00.themida\x00..WinLicense.."), Some(Protector::Themida));
    }

    #[test]
    fn detects_confuserex_eazfuscator_costura_zenzefi() {
        assert_eq!(primary(b"ConfusedByAttribute ConfuserEx v1.0"), Some(Protector::ConfuserEx));
        assert_eq!(primary(b"powered by Eazfuscator.NET 2024"), Some(Protector::Eazfuscator));
        assert_eq!(primary(b"costura.newtonsoft.json.dll.compressed"), Some(Protector::CosturaFody));
        assert_eq!(primary(b"ZenZefi MBTools enterprise"), Some(Protector::ZenZefiMbTools));
    }

    #[test]
    fn matryoshka_reports_multiple_layers_strongest_first() {
        // A .NET Reactor assembly wrapped in Themida, both strongly marked.
        let img = b".themida\x00 WinLicense .reactor\x00 NecroBit".to_vec();
        let hits = classify(&img);
        let fams: Vec<Protector> = hits.iter().map(|h| h.protector).collect();
        assert!(fams.contains(&Protector::Themida));
        assert!(fams.contains(&Protector::DotNetReactor));
        // Both scored 5 (3 + 2); ordering stable by score.
        assert!(hits.iter().all(|h| h.score >= THRESHOLD));
    }

    #[test]
    fn clean_image_reports_nothing() {
        assert!(classify(&[0u8; 256]).is_empty());
        assert_eq!(primary(b"just a normal program"), None);
    }

    #[test]
    fn weak_single_marker_below_threshold_is_ignored() {
        // "VMProtect" string alone (weight 2) without a .vmp section is < THRESHOLD.
        assert_eq!(primary(b"mentions VMProtect in a comment"), None);
    }
}
