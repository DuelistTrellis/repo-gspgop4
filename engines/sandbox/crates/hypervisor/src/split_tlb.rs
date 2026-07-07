//! Split-TLB / shadow-page model — Masterplan v8.0 Innovation IX
//! ("Execution-vs-Read Isolation"), in a host-testable form.
//!
//! Advanced protectors (VMProtect, Themida) continuously read their own code to
//! verify checksums (integrity checks). If we patch or dump a handler, that read
//! path notices the modification and crashes the process. The VMM defeats this
//! by mapping **two different physical pages** behind one guest-linear page via
//! EPT, and flipping between them on the access type:
//!
//!   * **read/write view** — the *original* (encrypted / unmodified) bytes. Any
//!     data read (an integrity check) is served this view, so the checksum still
//!     matches and the protector believes it is intact.
//!   * **execute view** — our *cleaned / devirtualized* bytes. Instruction
//!     fetches are served this view, so the CPU runs the analyzed code.
//!
//! The hardware path (toggling EPT R/W vs X on EPT-violation) lives in
//! `ring_minus1::ept`; this module is the same policy in ordinary Rust so the
//! isolation guarantee is unit-tested on any host.

use std::collections::BTreeMap;

use crate::wx::Pfn;

/// The two physical backings for one guest-linear page.
#[derive(Debug, Clone)]
struct ShadowPage {
    /// Bytes served to reads / integrity checks (original, untouched).
    read_view: Vec<u8>,
    /// Bytes served to instruction fetches (our cleaned code).
    exec_view: Vec<u8>,
    reads: u64,
    execs: u64,
}

/// Records access to a split page, for the D4 "Split-TLB" telemetry panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Read,
    Execute,
}

/// Manages shadow pages and enforces read-vs-execute isolation.
#[derive(Debug, Default)]
pub struct SplitTlb {
    pages: BTreeMap<Pfn, ShadowPage>,
}

impl SplitTlb {
    pub fn new() -> Self {
        Self::default()
    }

    /// Install a split mapping: `read_view` is what the guest sees when it reads
    /// the page (integrity check), `exec_view` is what actually executes.
    pub fn split(&mut self, pfn: Pfn, read_view: Vec<u8>, exec_view: Vec<u8>) {
        self.pages.insert(
            pfn,
            ShadowPage { read_view, exec_view, reads: 0, execs: 0 },
        );
    }

    /// Whether a page has diverging views (i.e. we hid a modification behind it).
    pub fn is_split(&self, pfn: Pfn) -> bool {
        self.pages.get(&pfn).is_some_and(|p| p.read_view != p.exec_view)
    }

    /// Model a data read (e.g. an integrity-check checksum pass): returns the
    /// original read-view bytes, so the protector's hash still matches.
    pub fn on_read(&mut self, pfn: Pfn) -> Option<&[u8]> {
        let p = self.pages.get_mut(&pfn)?;
        p.reads += 1;
        Some(&p.read_view)
    }

    /// Model an instruction fetch: returns our cleaned exec-view bytes.
    pub fn on_exec(&mut self, pfn: Pfn) -> Option<&[u8]> {
        let p = self.pages.get_mut(&pfn)?;
        p.execs += 1;
        Some(&p.exec_view)
    }

    /// Does an integrity check over `pfn` still pass against `expected`? Because
    /// reads are served the untouched view, a checksum of the original bytes
    /// matches even though a different (cleaned) page executes.
    pub fn integrity_check_passes(&mut self, pfn: Pfn, expected: &[u8]) -> bool {
        self.on_read(pfn).map(|v| v == expected).unwrap_or(false)
    }

    /// (reads, execs) counters for a page — feeds the GUI telemetry panel.
    pub fn access_counts(&self, pfn: Pfn) -> (u64, u64) {
        self.pages.get(&pfn).map(|p| (p.reads, p.execs)).unwrap_or((0, 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (SplitTlb, Vec<u8>, Vec<u8>) {
        let original = b"\xEB\xFE ...encrypted handler bytes...".to_vec();
        let cleaned = b"\x90\x90 ...devirtualized clean code...".to_vec();
        let mut t = SplitTlb::new();
        t.split(0x1000, original.clone(), cleaned.clone());
        (t, original, cleaned)
    }

    #[test]
    fn read_and_exec_see_different_pages() {
        let (mut t, original, cleaned) = setup();
        assert!(t.is_split(0x1000));
        assert_eq!(t.on_read(0x1000).unwrap(), &original[..]);
        assert_eq!(t.on_exec(0x1000).unwrap(), &cleaned[..]);
    }

    #[test]
    fn integrity_check_passes_against_original() {
        let (mut t, original, _cleaned) = setup();
        // The protector checksums the page and expects the original bytes.
        assert!(t.integrity_check_passes(0x1000, &original));
        // ...but it never gets to see the cleaned code it actually runs.
        assert!(!t.integrity_check_passes(0x1000, b"\x90\x90 ...devirtualized clean code..."));
    }

    #[test]
    fn access_counts_track_views() {
        let (mut t, _o, _c) = setup();
        t.on_read(0x1000);
        t.on_read(0x1000);
        t.on_exec(0x1000);
        assert_eq!(t.access_counts(0x1000), (2, 1));
    }

    #[test]
    fn unsplit_page_is_transparent() {
        let mut t = SplitTlb::new();
        let bytes = b"identical".to_vec();
        t.split(0x2000, bytes.clone(), bytes.clone());
        assert!(!t.is_split(0x2000)); // views equal → nothing hidden
        let r = t.on_read(0x2000).unwrap().to_vec();
        let x = t.on_exec(0x2000).unwrap().to_vec();
        assert_eq!(r, x);
        assert!(t.on_read(0x3000).is_none()); // unmapped
    }
}
