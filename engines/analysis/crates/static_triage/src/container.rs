//! Container / wrapper introspection.
//!
//! Recognises the common ways a real payload is wrapped — Nullsoft NSIS and
//! Inno Setup installers, generic archive SFX stubs, and Costura.Fody managed
//! bundling — and enumerates the embedded payload names it can see statically.
//! Full byte-extraction of NSIS/Inno archives is delegated to the Windows
//! unprotect stage (or an external `7z`); here we identify and list, which is
//! the cross-platform part that runs everywhere including CI.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ContainerKind {
    None,
    Nsis,
    InnoSetup,
    Sfx,
    Costura,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContainerInfo {
    pub kind: ContainerKind,
    /// payload names visible statically (e.g. Costura resource entries).
    pub embedded: Vec<String>,
    pub note: String,
}

/// Classify the container and enumerate any statically visible payload names.
pub fn inspect(data: &[u8]) -> ContainerInfo {
    if find(data, b"Nullsoft").is_some() || find(data, b"NullsoftInst").is_some() {
        return ContainerInfo {
            kind: ContainerKind::Nsis,
            embedded: Vec::new(),
            note: "Nullsoft NSIS installer; payload is an LZMA/zlib firdata blob \
                   appended after the PE. Byte-extraction: Windows unprotect stage or `7z x`."
                .into(),
        };
    }
    if find(data, b"Inno Setup").is_some() {
        return ContainerInfo {
            kind: ContainerKind::InnoSetup,
            embedded: Vec::new(),
            note: "Inno Setup installer; payload in embedded/external .bin. \
                   Byte-extraction: innoextract or the Windows unprotect stage."
                .into(),
        };
    }
    let costura = costura_names(data);
    if !costura.is_empty() {
        return ContainerInfo {
            kind: ContainerKind::Costura,
            embedded: costura,
            note: "Costura.Fody bundles dependency assemblies as (usually deflate) \
                   managed resources embedded in the main assembly."
                .into(),
        };
    }
    // generic archive SFX stubs.
    if find(data, b"7z\xBC\xAF\x27\x1C").is_some() {
        return ContainerInfo {
            kind: ContainerKind::Sfx,
            embedded: Vec::new(),
            note: "7-Zip SFX stub; payload is a 7z archive. Extract with `7z x`.".into(),
        };
    }
    if find(data, b"Rar!\x1A\x07").is_some() {
        return ContainerInfo {
            kind: ContainerKind::Sfx,
            embedded: Vec::new(),
            note: "RAR SFX stub; payload is a RAR archive.".into(),
        };
    }
    ContainerInfo { kind: ContainerKind::None, embedded: Vec::new(), note: String::new() }
}

/// Scan for Costura resource names of the form `costura.<name>.dll[.compressed]`.
fn costura_names(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let needle = b"costura.";
    let mut i = 0usize;
    while i + needle.len() < data.len() {
        if &data[i..i + needle.len()] == needle {
            // read a bounded ASCII run: [A-Za-z0-9._-]
            let mut j = i;
            while j < data.len() && j - i < 160 {
                let c = data[j];
                let ok = c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-');
                if !ok {
                    break;
                }
                j += 1;
            }
            let name = String::from_utf8_lossy(&data[i..j]).to_string();
            if (name.ends_with(".dll") || name.ends_with(".compressed") || name.ends_with(".dll.compressed"))
                && !out.contains(&name)
            {
                out.push(name);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    out.sort();
    out.dedup();
    out.truncate(256);
    out
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_nsis() {
        let d = b"....Nullsoft.NSIS.exehead....";
        assert_eq!(inspect(d).kind, ContainerKind::Nsis);
    }

    #[test]
    fn detects_and_lists_costura() {
        let d = b"\x00costura.newtonsoft.json.dll.compressed\x00costura.metroframework.dll\x00";
        let info = inspect(d);
        assert_eq!(info.kind, ContainerKind::Costura);
        assert_eq!(info.embedded.len(), 2);
        assert!(info.embedded.iter().any(|n| n.contains("newtonsoft")));
    }

    #[test]
    fn plain_file_is_none() {
        assert_eq!(inspect(b"just some bytes").kind, ContainerKind::None);
    }
}
