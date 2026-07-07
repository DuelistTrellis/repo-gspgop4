//! Recursive provenance unwrapping — carve embedded payloads out of a parent
//! binary so the pipeline can see *what a file is actually made of*.
//!
//! The first real, cross-platform unwrapper here is for **Costura/Fody**: it
//! embeds each managed dependency as its own .NET manifest resource, stored in
//! the COR20 managed-resources directory as a length-prefixed blob that is
//! either raw (uncompressed) or raw-DEFLATE compressed (`System.IO.Compression`
//! / RFC-1951, the `*.compressed` resources). We recover them **without** the
//! metadata name tables: walk the length-prefixed region, and for each blob try
//! raw-inflate, keeping anything that turns out to be a PE (`MZ`).

use crate::pe::PeInfo;
use flate2::read::DeflateDecoder;
use std::io::Read;

/// A payload carved out of a parent binary.
#[derive(Debug, Clone)]
pub struct Carved {
    /// How it was obtained, e.g. `costura/deflate resource[3]`.
    pub source: String,
    /// Whether it was DEFLATE-compressed inside the parent.
    pub compressed: bool,
    pub data: Vec<u8>,
}

/// Hard bounds so a hostile/malformed sample can never exhaust memory or time.
const MAX_PAYLOADS: usize = 512;
const MAX_TOTAL_INFLATE: usize = 256 * 1024 * 1024; // 256 MiB total budget
const MAX_ONE_INFLATE: u64 = 96 * 1024 * 1024; // 96 MiB per resource

/// Carve embedded assemblies from a parsed .NET assembly's managed-resources
/// directory. Returns only blobs that decode to a PE image (embedded modules).
pub fn carve_dotnet_resources(data: &[u8], pe: &PeInfo) -> Vec<Carved> {
    let mut out = Vec::new();
    let Some((base, size)) = pe.dotnet_resources else {
        return out;
    };
    let end = base.saturating_add(size as usize).min(data.len());
    let mut off = base;
    let mut budget = MAX_TOTAL_INFLATE;
    let mut idx = 0usize;

    while off + 4 <= end && out.len() < MAX_PAYLOADS {
        let len = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]) as usize;
        off += 4;
        if len == 0 || off.saturating_add(len) > end {
            break;
        }
        let blob = &data[off..off + len];
        off += len;
        let this = idx;
        idx += 1;

        // 1) stored uncompressed — already a PE image.
        if is_pe(blob) {
            out.push(Carved {
                source: format!("costura/raw resource[{this}]"),
                compressed: false,
                data: blob.to_vec(),
            });
            continue;
        }
        // 2) raw-DEFLATE stream (Costura `*.compressed`) — inflate, keep if PE.
        if let Some(inflated) = try_inflate(blob, budget) {
            budget = budget.saturating_sub(inflated.len());
            if is_pe(&inflated) {
                out.push(Carved {
                    source: format!("costura/deflate resource[{this}]"),
                    compressed: true,
                    data: inflated,
                });
            }
        }
    }
    out
}

fn is_pe(b: &[u8]) -> bool {
    b.len() >= 2 && &b[..2] == b"MZ"
}

fn try_inflate(blob: &[u8], budget: usize) -> Option<Vec<u8>> {
    if blob.is_empty() || budget == 0 {
        return None;
    }
    let cap = (budget as u64).min(MAX_ONE_INFLATE);
    let mut dec = DeflateDecoder::new(blob).take(cap);
    let mut out = Vec::new();
    match dec.read_to_end(&mut out) {
        Ok(_) if !out.is_empty() => Some(out),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::DeflateEncoder, Compression};
    use std::io::Write;

    #[test]
    fn inflate_roundtrip_recovers_pe() {
        let fake_pe = b"MZ\x90\x00 this is a tiny fake embedded assembly body";
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(fake_pe).unwrap();
        let compressed = enc.finish().unwrap();
        let got = try_inflate(&compressed, MAX_TOTAL_INFLATE).unwrap();
        assert_eq!(got, fake_pe);
        assert!(is_pe(&got));
    }

    #[test]
    fn non_deflate_blob_is_ignored() {
        assert!(try_inflate(b"\xff\xff\xff\xff not deflate", MAX_TOTAL_INFLATE).is_none());
    }
}
