//! Cross-framework runtime detection — Masterplan v8.0 Phase D1
//! (Cross-Framework Unwrapping), host-testable.
//!
//! `NrsAgent` must reconstruct not just .NET Core/Framework but Native AOT,
//! IL2CPP, Delphi/C++Builder stubs and Go runtimes. Before picking a
//! reconstruction pipeline we classify the runtime from cheap, stable byte
//! markers in the image (section names, embedded runtime strings, metadata
//! signatures). This is signatureless w.r.t. the *protector* but keyed on
//! *runtime* fingerprints, which are structural and reliable.

/// Recognised managed/native runtimes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framework {
    DotNet,
    NativeAot,
    Il2Cpp,
    Go,
    DelphiCppBuilder,
    Unknown,
}

/// A marker: a byte needle plus the runtime it indicates and a confidence.
struct Marker {
    needle: &'static [u8],
    fw: Framework,
    weight: u32,
}

const MARKERS: &[Marker] = &[
    // .NET: ECMA-335 metadata "BSJB" signature + CLR runtime string.
    Marker { needle: b"BSJB", fw: Framework::DotNet, weight: 3 },
    Marker { needle: b".NETFramework", fw: Framework::DotNet, weight: 2 },
    Marker { needle: b"mscoree.dll", fw: Framework::DotNet, weight: 2 },
    // Native AOT (.NET published AOT) — well-known section/symbol names.
    Marker { needle: b"hydrated", fw: Framework::NativeAot, weight: 2 },
    Marker { needle: b"__modules", fw: Framework::NativeAot, weight: 2 },
    Marker { needle: b"RhpNewFast", fw: Framework::NativeAot, weight: 3 },
    // IL2CPP (Unity) — global-metadata + il2cpp symbols.
    Marker { needle: b"global-metadata.dat", fw: Framework::Il2Cpp, weight: 3 },
    Marker { needle: b"il2cpp", fw: Framework::Il2Cpp, weight: 2 },
    Marker { needle: b"Il2CppClass", fw: Framework::Il2Cpp, weight: 2 },
    // Go runtime — build-id string and runtime symbols.
    Marker { needle: b"Go build ID:", fw: Framework::Go, weight: 3 },
    Marker { needle: b"runtime.morestack", fw: Framework::Go, weight: 3 },
    Marker { needle: b"go:buildid", fw: Framework::Go, weight: 2 },
    // Delphi / C++ Builder — Borland/Embarcadero RTL markers.
    Marker { needle: b"Borland", fw: Framework::DelphiCppBuilder, weight: 2 },
    Marker { needle: b"Embarcadero", fw: Framework::DelphiCppBuilder, weight: 2 },
    Marker { needle: b"System.SysUtils", fw: Framework::DelphiCppBuilder, weight: 3 },
];

/// A per-framework confidence tally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub framework: Framework,
    pub score: u32,
    pub markers: Vec<&'static str>,
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Classify the dominant runtime in `image`. Returns the highest-scoring
/// framework (or `Unknown` with score 0 if no marker hit).
pub fn detect(image: &[u8]) -> Detection {
    // Accumulate scores per framework.
    let mut scores: Vec<(Framework, u32, Vec<&'static str>)> = Vec::new();
    for m in MARKERS {
        if contains(image, m.needle) {
            let name = std::str::from_utf8(m.needle).unwrap_or("<bin>");
            match scores.iter_mut().find(|(f, _, _)| *f == m.fw) {
                Some(e) => {
                    e.1 += m.weight;
                    e.2.push(name);
                }
                None => scores.push((m.fw, m.weight, vec![name])),
            }
        }
    }
    match scores.into_iter().max_by_key(|(_, s, _)| *s) {
        Some((fw, score, markers)) => Detection { framework: fw, score, markers },
        None => Detection { framework: Framework::Unknown, score: 0, markers: vec![] },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_dotnet_by_metadata_signature() {
        let mut img = vec![0u8; 64];
        img.extend_from_slice(b"....BSJB....mscoree.dll....");
        let d = detect(&img);
        assert_eq!(d.framework, Framework::DotNet);
        assert!(d.score >= 3);
    }

    #[test]
    fn detects_go_runtime() {
        let img = b"blah Go build ID: abc runtime.morestack tail".to_vec();
        assert_eq!(detect(&img).framework, Framework::Go);
    }

    #[test]
    fn detects_il2cpp_and_native_aot() {
        assert_eq!(detect(b"xx global-metadata.dat il2cpp yy").framework, Framework::Il2Cpp);
        assert_eq!(detect(b"..RhpNewFast..__modules..").framework, Framework::NativeAot);
    }

    #[test]
    fn detects_delphi() {
        assert_eq!(detect(b"...System.SysUtils...Embarcadero...").framework,
            Framework::DelphiCppBuilder);
    }

    #[test]
    fn unknown_when_no_markers() {
        let d = detect(&[0u8; 128]);
        assert_eq!(d.framework, Framework::Unknown);
        assert_eq!(d.score, 0);
    }

    #[test]
    fn strongest_signal_wins_on_mixed_image() {
        // A Go binary that merely mentions "il2cpp" in a string table.
        let img = b"Go build ID: X runtime.morestack go:buildid ... il2cpp".to_vec();
        assert_eq!(detect(&img).framework, Framework::Go);
    }
}
