//! Minimal, bounds-checked PE/PE32+ parser (no external crates).
//!
//! Extracts everything the triage heuristics need: sections (with per-section
//! Shannon entropy), the import DLL list, and .NET/CLR metadata (presence plus
//! the metadata stream names such as `#~`, `#Strings`, `#US`, `#Blob`). Every
//! read is bounds-checked; malformed input yields `None`/empty rather than a
//! panic, so untrusted samples can never crash the triage pass.

use crate::entropy::shannon;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Section {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_ptr: u32,
    pub characteristics: u32,
    pub entropy: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeInfo {
    pub machine: u16,
    pub is_pe32_plus: bool,
    pub is_dll: bool,
    pub entry_point: u32,
    pub subsystem: u16,
    pub number_of_sections: u16,
    pub sections: Vec<Section>,
    pub imports: Vec<String>,
    pub is_dotnet: bool,
    /// .NET metadata stream names (e.g. `#~`, `#Strings`, `#US`, `#GUID`, `#Blob`).
    pub dotnet_streams: Vec<String>,
    /// .NET managed-resources directory `(file_offset, size)` from the COR20
    /// header, when present — the region embedded assemblies (Costura) live in.
    pub dotnet_resources: Option<(usize, u32)>,
    /// Overall file entropy (bits/byte).
    pub file_entropy: f64,
}

fn u16le(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn u32le(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Translate an RVA into a file offset using the section table.
fn rva_to_off(sections: &[Section], rva: u32) -> Option<usize> {
    for s in sections {
        let start = s.virtual_address;
        let size = s.virtual_size.max(s.raw_size);
        if rva >= start && rva < start.saturating_add(size) {
            let delta = rva - start;
            if delta < s.raw_size {
                return Some(s.raw_ptr.saturating_add(delta) as usize);
            }
        }
    }
    None
}

/// Parse a PE image. Returns `None` if the buffer is not a PE at all.
pub fn parse(data: &[u8]) -> Option<PeInfo> {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return None;
    }
    let pe_off = u32le(data, 0x3c)? as usize;
    if data.get(pe_off..pe_off + 4)? != b"PE\0\0" {
        return None;
    }
    let coff = pe_off + 4;
    let machine = u16le(data, coff)?;
    let number_of_sections = u16le(data, coff + 2)?;
    let opt_size = u16le(data, coff + 16)? as usize;
    let characteristics = u16le(data, coff + 18)?;
    let is_dll = characteristics & 0x2000 != 0;

    let opt = coff + 20;
    let magic = u16le(data, opt)?;
    let is_pe32_plus = magic == 0x20b;
    let entry_point = u32le(data, opt + 16).unwrap_or(0);
    // subsystem + data-directory base differ between PE32 and PE32+.
    let (subsystem_off, dd_base) = if is_pe32_plus {
        (opt + 68, opt + 0x70)
    } else {
        (opt + 68, opt + 0x60)
    };
    let subsystem = u16le(data, subsystem_off).unwrap_or(0);

    // --- section table ---------------------------------------------------
    let sec_table = opt + opt_size;
    let mut sections = Vec::new();
    for i in 0..number_of_sections as usize {
        let o = sec_table + i * 40;
        let Some(raw_name) = data.get(o..o + 8) else { break };
        let name = String::from_utf8_lossy(raw_name)
            .trim_end_matches('\0')
            .trim_end()
            .to_string();
        let virtual_size = u32le(data, o + 8).unwrap_or(0);
        let virtual_address = u32le(data, o + 12).unwrap_or(0);
        let raw_size = u32le(data, o + 16).unwrap_or(0);
        let raw_ptr = u32le(data, o + 20).unwrap_or(0);
        let chars = u32le(data, o + 36).unwrap_or(0);
        let seg = data
            .get(raw_ptr as usize..(raw_ptr as usize).saturating_add(raw_size as usize))
            .unwrap_or(&[]);
        sections.push(Section {
            name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_ptr,
            characteristics: chars,
            entropy: shannon(seg),
        });
    }

    // --- data directories: import (1), CLR/COR20 (14) --------------------
    let (import_rva, _import_sz) = read_dir(data, dd_base, 1).unwrap_or((0, 0));
    let (clr_rva, clr_sz) = read_dir(data, dd_base, 14).unwrap_or((0, 0));
    let is_dotnet = clr_rva != 0 && clr_sz != 0;

    let imports = parse_imports(data, &sections, import_rva);
    let (dotnet_streams, dotnet_resources) = if is_dotnet {
        (
            parse_dotnet_streams(data, &sections, clr_rva),
            parse_dotnet_resources(data, &sections, clr_rva),
        )
    } else {
        (Vec::new(), None)
    };

    Some(PeInfo {
        machine,
        is_pe32_plus,
        is_dll,
        entry_point,
        subsystem,
        number_of_sections,
        sections,
        imports,
        is_dotnet,
        dotnet_streams,
        dotnet_resources,
        file_entropy: shannon(data),
    })
}

/// Read the managed-resources directory `(file_offset, size)` from the COR20
/// header (IMAGE_COR20_HEADER.Resources at +24 RVA, +28 size).
fn parse_dotnet_resources(data: &[u8], sections: &[Section], clr_rva: u32) -> Option<(usize, u32)> {
    let cor = rva_to_off(sections, clr_rva)?;
    let res_rva = u32le(data, cor + 24)?;
    let res_sz = u32le(data, cor + 28)?;
    if res_rva == 0 || res_sz == 0 {
        return None;
    }
    let off = rva_to_off(sections, res_rva)?;
    // clamp size to what is actually in the file.
    if off >= data.len() {
        return None;
    }
    let avail = (data.len() - off) as u32;
    Some((off, res_sz.min(avail)))
}

fn read_dir(data: &[u8], dd_base: usize, index: usize) -> Option<(u32, u32)> {
    let o = dd_base + index * 8;
    Some((u32le(data, o)?, u32le(data, o + 4)?))
}

/// Walk the import directory and collect imported DLL names.
fn parse_imports(data: &[u8], sections: &[Section], import_rva: u32) -> Vec<String> {
    let mut out = Vec::new();
    if import_rva == 0 {
        return out;
    }
    let Some(mut off) = rva_to_off(sections, import_rva) else { return out };
    // Each IMAGE_IMPORT_DESCRIPTOR is 20 bytes; Name is at +12 (RVA).
    for _ in 0..1024 {
        let Some(name_rva) = u32le(data, off + 12) else { break };
        let original_first_thunk = u32le(data, off).unwrap_or(0);
        if name_rva == 0 && original_first_thunk == 0 {
            break; // null terminator descriptor
        }
        if name_rva != 0 {
            if let Some(str_off) = rva_to_off(sections, name_rva) {
                if let Some(name) = read_cstr(data, str_off, 128) {
                    if !name.is_empty() {
                        out.push(name);
                    }
                }
            }
        }
        off += 20;
        if out.len() >= 256 {
            break;
        }
    }
    out.sort();
    out.dedup();
    out
}

fn read_cstr(data: &[u8], off: usize, max: usize) -> Option<String> {
    let end = (off + max).min(data.len());
    let slice = data.get(off..end)?;
    let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    Some(String::from_utf8_lossy(&slice[..nul]).to_string())
}

/// Parse the CLI metadata root reachable from the COR20 header and collect the
/// stream names. Layout: COR20 header (+8 → MetaData directory RVA/size) →
/// metadata root ("BSJB" signature) → version string → stream headers.
fn parse_dotnet_streams(data: &[u8], sections: &[Section], clr_rva: u32) -> Vec<String> {
    let mut streams = Vec::new();
    let Some(cor_off) = rva_to_off(sections, clr_rva) else { return streams };
    // COR20: cb(4) major(2) minor(2) MetaData(RVA u32, size u32) at +8.
    let Some(md_rva) = u32le(data, cor_off + 8) else { return streams };
    let Some(md_off) = rva_to_off(sections, md_rva) else { return streams };
    if data.get(md_off..md_off + 4) != Some(b"BSJB") {
        return streams;
    }
    // +12: version length (u32, 4-byte aligned string) → then flags(2) streams(2).
    let Some(ver_len) = u32le(data, md_off + 12) else { return streams };
    let ver_len = ((ver_len + 3) & !3) as usize; // 4-byte align
    let mut p = md_off + 16 + ver_len;
    let Some(n_streams) = u16le(data, p + 2) else { return streams };
    p += 4;
    for _ in 0..n_streams.min(64) {
        // stream header: offset(4) size(4) name(ASCII, nul-terminated, 4-aligned)
        if u32le(data, p).is_none() {
            break;
        }
        let name_off = p + 8;
        let Some(name) = read_cstr(data, name_off, 32) else { break };
        let name_len = name.len() + 1;
        let name_len = (name_len + 3) & !3; // 4-byte align including nul
        streams.push(name);
        p = name_off + name_len;
    }
    streams
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_pe() {
        assert!(parse(b"not a pe").is_none());
        assert!(parse(&[]).is_none());
    }

    #[test]
    fn parses_minimal_headers_without_panic() {
        // MZ + e_lfanew → PE\0\0 + minimal COFF/optional header.
        let mut d = vec![0u8; 0x200];
        d[0] = b'M';
        d[1] = b'Z';
        let pe_off = 0x80u32;
        d[0x3c..0x40].copy_from_slice(&pe_off.to_le_bytes());
        let o = pe_off as usize;
        d[o..o + 4].copy_from_slice(b"PE\0\0");
        d[o + 4..o + 6].copy_from_slice(&0x14cu16.to_le_bytes()); // machine i386
        d[o + 6..o + 8].copy_from_slice(&0u16.to_le_bytes()); // 0 sections
        d[o + 16..o + 18].copy_from_slice(&0xE0u16.to_le_bytes()); // opt size
        d[o + 20..o + 22].copy_from_slice(&0x10bu16.to_le_bytes()); // PE32 magic
        let pe = parse(&d).expect("should parse");
        assert_eq!(pe.machine, 0x14c);
        assert!(!pe.is_pe32_plus);
        assert!(!pe.is_dotnet);
    }
}
