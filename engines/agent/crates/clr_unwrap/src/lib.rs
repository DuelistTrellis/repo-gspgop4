//! `clr_unwrap` — static CLR unwrap (Masterplan v6.0 phase D1).
//!
//! Many .NET protectors and single-file packers (Costura.Fody, ILRepack-style
//! embedders, self-extractors) hide their real assemblies as **embedded managed
//! resources**, usually raw-DEFLATE compressed. Where [`agent_core`] captures the
//! decrypted IL from a *running* process, this crate does the opposite: it pulls
//! those payloads *statically*, straight out of a .NET PE on disk — no process,
//! no Windows, so it runs and is unit-tested right here.
//!
//! Pipeline:
//!   1. [`locate_resources_region`] parses the PE + CLI (COR20) header and returns
//!      the embedded-resources blob.
//!   2. [`scan_resource_region`] walks that blob as the contiguous
//!      `[u32 length][data]` records the CLR lays resources out in, and for each
//!      record decides whether it is (a) a raw managed PE (`MZ…`), (b) a
//!      raw-DEFLATE stream that inflates to one (Costura's `*.compressed`), or
//!      (c) not an assembly (skipped).
//!   3. [`extract_embedded_assemblies`] ties the two together.
//!
//! The record walk is a sound over-approximation: every returned blob is verified
//! to be a PE (`MZ` + a plausible `PE\0\0` at `e_lfanew`), so false positives do
//! not leak into the artifact store.

use flate2::read::DeflateDecoder;
use std::io::Read;

mod engine;
pub use engine::{register, ClrUnwrapEngine};

// Masterplan v7.0 Innovation VIII: ECMA-335 metadata validation/repair (AARE).
pub mod aare;

// Masterplan v7.0 Part 1 — .NET Reactor / modern-protector specific recovery.
pub mod necrobit; // 1.1 NecroBit / IL-method-stripping recovery
pub mod delegates; // 1.3 dynamic proxy-delegate collapsing
pub mod strdecrypt; // 1.4 stack-trace-gated string decryption

/// An assembly recovered from an embedded resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extracted {
    /// Whether it was raw-DEFLATE compressed in the resource (Costura style).
    pub compressed: bool,
    /// Offset of the resource record inside the resources region.
    pub region_offset: usize,
    /// The decompressed PE bytes.
    pub data: Vec<u8>,
}

/// True if `data` looks like a PE image (`MZ` + `PE\0\0` at the `e_lfanew` offset).
pub fn is_pe(data: &[u8]) -> bool {
    if data.len() < 0x40 || &data[..2] != b"MZ" {
        return false;
    }
    let e_lfanew = u32::from_le_bytes([data[0x3c], data[0x3d], data[0x3e], data[0x3f]]) as usize;
    e_lfanew + 4 <= data.len() && &data[e_lfanew..e_lfanew + 4] == b"PE\0\0"
}

/// Try to raw-inflate `blob`; returns the bytes only if they form a PE.
fn try_inflate_pe(blob: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut dec = DeflateDecoder::new(blob);
    // A truncated/garbage stream errors out — that just means "not a match".
    if dec.read_to_end(&mut out).is_ok() && is_pe(&out) {
        Some(out)
    } else {
        None
    }
}

/// Walk an embedded-resources region as the contiguous `[u32 length][data]`
/// records the CLR emits, extracting every record that is (or inflates to) a PE.
///
/// This does not consult the `ManifestResource` metadata table: resource records
/// are stored back-to-back in emission order, so a straight sequential walk
/// recovers them, and each candidate is PE-verified before being accepted.
pub fn scan_resource_region(region: &[u8]) -> Vec<Extracted> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= region.len() {
        let len = u32::from_le_bytes([
            region[pos],
            region[pos + 1],
            region[pos + 2],
            region[pos + 3],
        ]) as usize;
        let start = pos + 4;
        // A bogus length means we have lost record alignment; stop rather than
        // fabricate records from arbitrary bytes.
        if len == 0 || start + len > region.len() {
            break;
        }
        let blob = &region[start..start + len];
        if is_pe(blob) {
            out.push(Extracted { compressed: false, region_offset: pos, data: blob.to_vec() });
        } else if let Some(pe) = try_inflate_pe(blob) {
            out.push(Extracted { compressed: true, region_offset: pos, data: pe });
        }
        pos = start + len;
    }
    out
}

/// Heuristic: does this assembly appear to use Costura.Fody? Costura names its
/// embedded resources `costura.<assembly>.dll[.compressed]`; the lowercase name
/// survives verbatim in the `#Strings` heap.
pub fn uses_costura(pe: &[u8]) -> bool {
    find_subslice(pe, b"costura.").is_some()
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

// ---------------------------------------------------------------------------
// Minimal PE / CLI parsing to locate the embedded-resources region.
// ---------------------------------------------------------------------------

struct Section {
    virtual_address: u32,
    virtual_size: u32,
    raw_ptr: u32,
    raw_size: u32,
}

/// Translate an RVA to a file offset using the section table.
fn rva_to_offset(sections: &[Section], rva: u32) -> Option<usize> {
    for s in sections {
        let size = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_address && rva < s.virtual_address + size {
            let delta = rva - s.virtual_address;
            if delta < s.raw_size {
                return Some((s.raw_ptr + delta) as usize);
            }
        }
    }
    None
}

fn rd_u16(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn rd_u32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Parse a PE and return the bytes of its CLI (managed) embedded-resources
/// region, or `None` if the file is not a managed image / has no resources.
pub fn locate_resources_region(pe: &[u8]) -> Option<Vec<u8>> {
    if !is_pe(pe) {
        return None;
    }
    let e_lfanew = rd_u32(pe, 0x3c)? as usize;
    let coff = e_lfanew + 4;
    let num_sections = rd_u16(pe, coff + 2)? as usize;
    let opt_size = rd_u16(pe, coff + 16)? as usize;
    let opt = coff + 20;
    let magic = rd_u16(pe, opt)?;
    // PE32 (0x10b): data dirs at opt+96; PE32+ (0x20b): at opt+112.
    let (dd_off, _is_pe32plus) = match magic {
        0x10b => (opt + 96, false),
        0x20b => (opt + 112, true),
        _ => return None,
    };
    // Data directory 14 = CLR runtime header (COR20).
    let cor20_rva = rd_u32(pe, dd_off + 14 * 8)?;
    if cor20_rva == 0 {
        return None;
    }

    // Section table follows the optional header.
    let sec_table = opt + opt_size;
    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let s = sec_table + i * 40;
        sections.push(Section {
            virtual_size: rd_u32(pe, s + 8)?,
            virtual_address: rd_u32(pe, s + 12)?,
            raw_size: rd_u32(pe, s + 16)?,
            raw_ptr: rd_u32(pe, s + 20)?,
        });
    }

    // COR20 header: cb(4) ver(4) MetaData(rva4,size4) Flags(4) Entry(4)
    //               Resources(rva4,size4) ...
    let cor = rva_to_offset(&sections, cor20_rva)?;
    let res_rva = rd_u32(pe, cor + 24)?;
    let res_size = rd_u32(pe, cor + 28)? as usize;
    if res_rva == 0 || res_size == 0 {
        return None;
    }
    let res_off = rva_to_offset(&sections, res_rva)?;
    pe.get(res_off..res_off + res_size).map(|s| s.to_vec())
}

/// End-to-end: parse a .NET PE and return every embedded managed assembly.
pub fn extract_embedded_assemblies(pe: &[u8]) -> Vec<Extracted> {
    match locate_resources_region(pe) {
        Some(region) => scan_resource_region(&region),
        None => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use std::io::Write;

    /// A byte string that passes `is_pe` (MZ + PE\0\0 at e_lfanew=0x40).
    fn fake_pe(tag: u8) -> Vec<u8> {
        let mut v = vec![0u8; 0x48];
        v[0] = b'M';
        v[1] = b'Z';
        // e_lfanew = 0x40
        v[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        v[0x40..0x44].copy_from_slice(b"PE\0\0");
        v.push(tag); // make distinct
        v
    }

    fn deflate(data: &[u8]) -> Vec<u8> {
        let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn record(payload: &[u8]) -> Vec<u8> {
        let mut r = (payload.len() as u32).to_le_bytes().to_vec();
        r.extend_from_slice(payload);
        r
    }

    #[test]
    fn is_pe_accepts_and_rejects() {
        assert!(is_pe(&fake_pe(1)));
        assert!(!is_pe(b"not a pe"));
        assert!(!is_pe(b"MZ")); // too short
    }

    #[test]
    fn extracts_raw_embedded_assembly() {
        let pe = fake_pe(7);
        let region = record(&pe);
        let got = scan_resource_region(&region);
        assert_eq!(got.len(), 1);
        assert!(!got[0].compressed);
        assert_eq!(got[0].data, pe);
    }

    #[test]
    fn extracts_costura_compressed_assembly() {
        let pe = fake_pe(9);
        let region = record(&deflate(&pe));
        let got = scan_resource_region(&region);
        assert_eq!(got.len(), 1);
        assert!(got[0].compressed, "should be recognised as deflate-compressed");
        assert_eq!(got[0].data, pe);
    }

    #[test]
    fn mixed_region_recovers_all_pe_records() {
        let a = fake_pe(1);
        let b = fake_pe(2);
        let mut region = Vec::new();
        region.extend_from_slice(&record(&a)); // raw PE
        region.extend_from_slice(&record(b"just a string, not an assembly")); // skipped
        region.extend_from_slice(&record(&deflate(&b))); // compressed PE
        let got = scan_resource_region(&region);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].data, a);
        assert_eq!(got[1].data, b);
        assert!(!got[0].compressed && got[1].compressed);
    }

    #[test]
    fn bogus_length_stops_walk_without_panic() {
        // length says 9999 but region is short → stop, no records, no panic.
        let mut region = 9999u32.to_le_bytes().to_vec();
        region.extend_from_slice(b"short");
        assert!(scan_resource_region(&region).is_empty());
    }

    #[test]
    fn detects_costura_marker() {
        assert!(uses_costura(b"....costura.newtonsoft.json.dll.compressed...."));
        assert!(!uses_costura(b"nothing to see here"));
    }

    #[test]
    fn non_managed_pe_has_no_region() {
        // a PE with no data directories at all → not managed.
        assert!(locate_resources_region(&fake_pe(1)).is_none());
        assert!(extract_embedded_assemblies(&fake_pe(1)).is_empty());
    }

    #[test]
    fn rva_translation() {
        let sections = vec![Section {
            virtual_address: 0x2000,
            virtual_size: 0x1000,
            raw_ptr: 0x400,
            raw_size: 0x1000,
        }];
        assert_eq!(rva_to_offset(&sections, 0x2000), Some(0x400));
        assert_eq!(rva_to_offset(&sections, 0x2010), Some(0x410));
        assert_eq!(rva_to_offset(&sections, 0x9999), None);
    }
}
