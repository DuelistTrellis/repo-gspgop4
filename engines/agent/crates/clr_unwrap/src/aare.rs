//! AARE — Automated Assembly Repair Engine (Masterplan v7.0 Innovation VIII).
//!
//! Raw dumps of managed assemblies pulled from memory frequently have a mangled
//! metadata root: truncated stream sizes, offsets that point past the image, or
//! a missing/duplicated heap. Any of these makes ILSpy/dnSpy refuse the file.
//!
//! AARE parses the ECMA-335 metadata root (the `BSJB` signature and its stream
//! headers — `#~`/`#-`, `#Strings`, `#US`, `#GUID`, `#Blob`), validates it
//! against the spec, and applies conservative repairs (clamping stream extents
//! that overflow the blob) so the structure is well-formed again. It never
//! invents bytes it cannot justify.
//!
//! This is a pure, allocation-only parser — no runtime, no Windows — so it is
//! unit-tested on any host.

/// ECMA-335 II.24.2.1: the metadata root begins with `BSJB` (little-endian
/// `0x424A5342`).
pub const METADATA_SIGNATURE: u32 = 0x424A_5342;

/// The five standard metadata heaps. `#~` is the compressed table stream; `#-`
/// is its uncompressed ("Edit-and-Continue") variant.
pub const KNOWN_STREAMS: &[&str] = &["#~", "#-", "#Strings", "#US", "#GUID", "#Blob"];

/// A single `StreamHeader` (offset/size relative to the metadata root + name).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamHeader {
    pub name: String,
    pub offset: u32,
    pub size: u32,
}

/// The parsed metadata root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataRoot {
    pub major_version: u16,
    pub minor_version: u16,
    pub version: String,
    pub streams: Vec<StreamHeader>,
}

impl MetadataRoot {
    pub fn stream(&self, name: &str) -> Option<&StreamHeader> {
        self.streams.iter().find(|s| s.name == name)
    }
    /// Does the assembly carry a table stream (`#~` or `#-`)?
    pub fn has_table_stream(&self) -> bool {
        self.stream("#~").is_some() || self.stream("#-").is_some()
    }
}

/// Why parsing failed outright (as opposed to a repairable inconsistency).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AareError {
    TooShort,
    BadSignature,
    TruncatedHeader,
}

fn rd_u16(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn rd_u32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Parse the metadata root out of a `#~`-rooted blob (the bytes the CLI data
/// directory `MetaData` points at). Returns structural errors only; semantic
/// inconsistencies are surfaced by [`validate`].
pub fn parse_metadata_root(blob: &[u8]) -> Result<MetadataRoot, AareError> {
    if blob.len() < 20 {
        return Err(AareError::TooShort);
    }
    if rd_u32(blob, 0).unwrap() != METADATA_SIGNATURE {
        return Err(AareError::BadSignature);
    }
    let major_version = rd_u16(blob, 4).ok_or(AareError::TruncatedHeader)?;
    let minor_version = rd_u16(blob, 6).ok_or(AareError::TruncatedHeader)?;
    // bytes 8..12 reserved
    let ver_len = rd_u32(blob, 12).ok_or(AareError::TruncatedHeader)? as usize;
    // Version string is padded to a 4-byte boundary.
    let ver_padded = ver_len.div_ceil(4) * 4;
    let ver_start = 16;
    let version_bytes = blob
        .get(ver_start..ver_start + ver_len)
        .ok_or(AareError::TruncatedHeader)?;
    let version = String::from_utf8_lossy(
        version_bytes.split(|&b| b == 0).next().unwrap_or(&[]),
    )
    .into_owned();

    let mut pos = ver_start + ver_padded;
    // flags(2) + stream count(2)
    let _flags = rd_u16(blob, pos).ok_or(AareError::TruncatedHeader)?;
    let count = rd_u16(blob, pos + 2).ok_or(AareError::TruncatedHeader)? as usize;
    pos += 4;

    let mut streams = Vec::with_capacity(count);
    for _ in 0..count {
        let offset = rd_u32(blob, pos).ok_or(AareError::TruncatedHeader)?;
        let size = rd_u32(blob, pos + 4).ok_or(AareError::TruncatedHeader)?;
        pos += 8;
        // Name: ASCII, null-terminated, padded to the next 4-byte boundary.
        let name_start = pos;
        let mut end = name_start;
        while end < blob.len() && blob[end] != 0 {
            end += 1;
        }
        if end >= blob.len() {
            return Err(AareError::TruncatedHeader);
        }
        let name = String::from_utf8_lossy(&blob[name_start..end]).into_owned();
        let name_len = end - name_start + 1; // include the NUL
        pos = name_start + name_len.div_ceil(4) * 4;
        streams.push(StreamHeader { name, offset, size });
    }

    Ok(MetadataRoot { major_version, minor_version, version, streams })
}

/// A single validation finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub stream: String,
    pub kind: IssueKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssueKind {
    /// `offset + size` exceeds the blob — a truncated/corrupt dump.
    ExtentOverflow { end: u64, blob_len: u64 },
    /// The same stream name appears more than once.
    Duplicate,
    /// A required heap (`#~`/`#-` or `#Strings`) is absent.
    MissingRequired,
    /// Stream name is not one the CLR emits (possible corruption).
    UnknownStream,
}

/// Report of a structural validation pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationReport {
    pub issues: Vec<Issue>,
}

impl ValidationReport {
    pub fn is_valid(&self) -> bool {
        self.issues.is_empty()
    }
}

/// Validate a parsed root against `blob_len` (the length of the whole metadata
/// blob the stream offsets are relative to).
pub fn validate(root: &MetadataRoot, blob_len: usize) -> ValidationReport {
    let mut issues = Vec::new();
    let mut seen: Vec<&str> = Vec::new();

    for s in &root.streams {
        let end = s.offset as u64 + s.size as u64;
        if end > blob_len as u64 {
            issues.push(Issue {
                stream: s.name.clone(),
                kind: IssueKind::ExtentOverflow { end, blob_len: blob_len as u64 },
            });
        }
        if seen.contains(&s.name.as_str()) {
            issues.push(Issue { stream: s.name.clone(), kind: IssueKind::Duplicate });
        }
        seen.push(&s.name);
        if !KNOWN_STREAMS.contains(&s.name.as_str()) {
            issues.push(Issue { stream: s.name.clone(), kind: IssueKind::UnknownStream });
        }
    }

    if !root.has_table_stream() {
        issues.push(Issue { stream: "#~".into(), kind: IssueKind::MissingRequired });
    }
    if root.stream("#Strings").is_none() {
        issues.push(Issue { stream: "#Strings".into(), kind: IssueKind::MissingRequired });
    }

    ValidationReport { issues }
}

/// What a repair pass changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepairLog {
    pub actions: Vec<String>,
}

/// Conservatively repair a root against `blob_len`: clamp any stream whose
/// extent overflows the blob so it ends exactly at the blob boundary. Returns
/// the repaired root and a log of the actions taken. Missing-heap and unknown-
/// stream issues are *reported* by [`validate`] but not fabricated here.
pub fn repair(root: &MetadataRoot, blob_len: usize) -> (MetadataRoot, RepairLog) {
    let mut log = RepairLog::default();
    let mut fixed = root.clone();
    for s in fixed.streams.iter_mut() {
        let end = s.offset as u64 + s.size as u64;
        if end > blob_len as u64 {
            let new_size = (blob_len as u64).saturating_sub(s.offset as u64) as u32;
            log.actions.push(format!(
                "clamp stream '{}' size {} -> {} (extent {} exceeded blob {})",
                s.name, s.size, new_size, end, blob_len
            ));
            s.size = new_size;
        }
    }
    (fixed, log)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal, well-formed metadata root with the given streams.
    fn build_root(version: &str, streams: &[(&str, u32, u32)]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&METADATA_SIGNATURE.to_le_bytes());
        v.extend_from_slice(&1u16.to_le_bytes()); // major
        v.extend_from_slice(&1u16.to_le_bytes()); // minor
        v.extend_from_slice(&0u32.to_le_bytes()); // reserved
        let mut vb = version.as_bytes().to_vec();
        vb.push(0);
        let ver_len = vb.len();
        let padded = ver_len.div_ceil(4) * 4;
        vb.resize(padded, 0);
        v.extend_from_slice(&(ver_len as u32).to_le_bytes());
        v.extend_from_slice(&vb);
        v.extend_from_slice(&0u16.to_le_bytes()); // flags
        v.extend_from_slice(&(streams.len() as u16).to_le_bytes());
        for (name, off, size) in streams {
            v.extend_from_slice(&off.to_le_bytes());
            v.extend_from_slice(&size.to_le_bytes());
            let mut nb = name.as_bytes().to_vec();
            nb.push(0);
            let np = nb.len().div_ceil(4) * 4;
            nb.resize(np, 0);
            v.extend_from_slice(&nb);
        }
        v
    }

    #[test]
    fn parses_a_well_formed_root() {
        let blob = build_root("v4.0.30319", &[("#~", 0x6c, 0x100), ("#Strings", 0x16c, 0x80)]);
        let root = parse_metadata_root(&blob).unwrap();
        assert_eq!(root.version, "v4.0.30319");
        assert_eq!(root.streams.len(), 2);
        assert!(root.has_table_stream());
        assert_eq!(root.stream("#Strings").unwrap().size, 0x80);
    }

    #[test]
    fn rejects_bad_signature() {
        let mut blob = build_root("v4", &[("#~", 0, 4)]);
        blob[0] = 0;
        assert_eq!(parse_metadata_root(&blob), Err(AareError::BadSignature));
        assert_eq!(parse_metadata_root(b"short"), Err(AareError::TooShort));
    }

    #[test]
    fn validate_flags_overflow_and_missing_heap() {
        // #Strings extends past the (small) blob; no #~/#- present.
        let blob = build_root("v4", &[("#Strings", 0x10, 0xFFFF)]);
        let root = parse_metadata_root(&blob).unwrap();
        let rep = validate(&root, blob.len());
        assert!(!rep.is_valid());
        assert!(rep.issues.iter().any(|i| matches!(i.kind, IssueKind::ExtentOverflow { .. })));
        assert!(rep.issues.iter().any(|i| matches!(i.kind, IssueKind::MissingRequired)));
    }

    #[test]
    fn repair_clamps_overflowing_stream() {
        let blob = build_root("v4", &[("#~", 0x10, 0x08), ("#Strings", 0x18, 0xFFFF)]);
        let root = parse_metadata_root(&blob).unwrap();
        assert!(!validate(&root, blob.len()).is_valid());
        let (fixed, log) = repair(&root, blob.len());
        assert_eq!(log.actions.len(), 1);
        // After repair the extent no longer overflows.
        let s = fixed.stream("#Strings").unwrap();
        assert_eq!(s.offset as usize + s.size as usize, blob.len());
        // Only the overflow issue is resolved; the root is otherwise complete.
        assert!(validate(&fixed, blob.len()).is_valid());
    }

    #[test]
    fn detects_duplicate_and_unknown_streams() {
        let blob = build_root("v4", &[("#~", 0, 4), ("#Strings", 4, 4), ("#Bogus", 8, 4), ("#~", 12, 4)]);
        let root = parse_metadata_root(&blob).unwrap();
        let rep = validate(&root, blob.len());
        assert!(rep.issues.iter().any(|i| matches!(i.kind, IssueKind::Duplicate)));
        assert!(rep.issues.iter().any(|i| matches!(i.kind, IssueKind::UnknownStream)));
    }
}
