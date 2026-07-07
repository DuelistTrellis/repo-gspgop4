//! Signature-scan offset adaptation — Masterplan v7.0 §5.2 / v8.0 critical list
//! (adapt `NrsAgent` to new `coreclr.dll` layouts), host-testable.
//!
//! .NET 9/10 shift internal JIT/profiler structure offsets between builds. Rather
//! than hard-code offsets per build, the agent scans `coreclr.dll` at startup for
//! a stable code pattern (with wildcards for the volatile bytes) and derives the
//! offset it needs — e.g. resolving a RIP-relative access to a global. This is
//! the classic AOB (array-of-bytes) scan with `??` wildcards plus rel32
//! resolution.

/// A parsed signature: `None` entries are wildcards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature(pub Vec<Option<u8>>);

/// Parse an IDA-style pattern like `"48 8B 05 ?? ?? ?? ??"`.
pub fn parse_pattern(pat: &str) -> Option<Signature> {
    let mut out = Vec::new();
    for tok in pat.split_whitespace() {
        if tok == "?" || tok == "??" {
            out.push(None);
        } else {
            out.push(Some(u8::from_str_radix(tok, 16).ok()?));
        }
    }
    if out.is_empty() {
        return None;
    }
    Some(Signature(out))
}

/// Find the first offset in `blob` matching `sig`.
pub fn find(blob: &[u8], sig: &Signature) -> Option<usize> {
    let n = sig.0.len();
    if n == 0 || n > blob.len() {
        return None;
    }
    'outer: for i in 0..=blob.len() - n {
        for (j, want) in sig.0.iter().enumerate() {
            if let Some(b) = want {
                if blob[i + j] != *b {
                    continue 'outer;
                }
            }
        }
        return Some(i);
    }
    None
}

/// Find every non-overlapping match (useful to assert uniqueness of a sig).
pub fn find_all(blob: &[u8], sig: &Signature) -> Vec<usize> {
    let n = sig.0.len();
    let mut hits = Vec::new();
    if n == 0 || n > blob.len() {
        return hits;
    }
    let mut i = 0;
    while i + n <= blob.len() {
        let ok = sig.0.iter().enumerate().all(|(j, want)| match want {
            Some(b) => blob[i + j] == *b,
            None => true,
        });
        if ok {
            hits.push(i);
            i += n;
        } else {
            i += 1;
        }
    }
    hits
}

/// Resolve a RIP-relative displacement. Given the offset of an instruction whose
/// rel32 field starts at `disp_off` and whose length is `insn_len`, return the
/// blob offset of the referenced global:
///   `target = disp_off + 4 + rel32`  (rel32 is relative to end of the disp),
/// adjusted so `disp_off + (insn_len - rel_field_at)` equals the next-insn point.
///
/// For the common `48 8B 05 <rel32>` (mov rax,[rip+rel32]) the displacement sits
/// at instruction+3 and the instruction is 7 bytes long.
pub fn resolve_rip_relative(blob: &[u8], insn_off: usize, disp_at: usize, insn_len: usize) -> Option<i64> {
    let disp_off = insn_off + disp_at;
    if disp_off + 4 > blob.len() {
        return None;
    }
    let rel = i32::from_le_bytes([
        blob[disp_off],
        blob[disp_off + 1],
        blob[disp_off + 2],
        blob[disp_off + 3],
    ]);
    let next = insn_off as i64 + insn_len as i64;
    Some(next + rel as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pattern_with_wildcards() {
        let s = parse_pattern("48 8B 05 ?? ?? ?? ??").unwrap();
        assert_eq!(s.0.len(), 7);
        assert_eq!(s.0[0], Some(0x48));
        assert_eq!(s.0[3], None);
        assert!(parse_pattern("").is_none());
        assert!(parse_pattern("ZZ").is_none());
    }

    #[test]
    fn finds_pattern_ignoring_wildcard_bytes() {
        let blob = [0x90, 0x90, 0x48, 0x8B, 0x05, 0x11, 0x22, 0x33, 0x44, 0xC3];
        let sig = parse_pattern("48 8B 05 ?? ?? ?? ??").unwrap();
        assert_eq!(find(&blob, &sig), Some(2));
    }

    #[test]
    fn resolves_rip_relative_global() {
        // At offset 2: mov rax,[rip+0x00000010]; instruction is 7 bytes.
        // rel32 = 0x10 → target = (2 + 7) + 0x10 = 25.
        let blob = [0x90, 0x90, 0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00, 0xC3, 0x00];
        let sig = parse_pattern("48 8B 05 ?? ?? ?? ??").unwrap();
        let off = find(&blob, &sig).unwrap();
        let target = resolve_rip_relative(&blob, off, 3, 7).unwrap();
        assert_eq!(target, 25);
    }

    #[test]
    fn find_all_reports_unique_hit() {
        let blob = [0x01, 0xAB, 0xCD, 0x02, 0xAB, 0xCD, 0x03];
        let sig = parse_pattern("AB CD").unwrap();
        assert_eq!(find_all(&blob, &sig), vec![1, 4]);
    }

    #[test]
    fn no_match_returns_none() {
        let sig = parse_pattern("DE AD BE EF").unwrap();
        assert_eq!(find(&[0u8; 32], &sig), None);
    }
}
