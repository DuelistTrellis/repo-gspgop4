//! W^X EPT policy model — the ring -1 generic-unpacker primitive (Masterplan
//! v6.0 phase D0), in a host-testable form.
//!
//! The VMM maps every guest page write-**xor**-execute at the EPT level: a page
//! is never simultaneously writable and executable. A packer/protector that
//! decrypts code into a buffer and then jumps to it therefore trips an EPT
//! *execute* violation the first time it runs freshly-written bytes — which is
//! exactly the moment the original code is in the clear. The VMM dumps the page
//! there and flips it back to execute-only.
//!
//! The real permission flips happen in `ring_minus1::ept` (no_std, hardware).
//! This module is the same state machine in ordinary Rust so the *policy* — and
//! the unpack-detection it produces — is unit-tested on any host.

use std::collections::BTreeMap;

/// EPT access permissions (mirrors `ring_minus1::ept::bits`). A tiny hand-rolled
/// bit set — avoids pulling in a dependency just for three bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Perm(u8);

impl Perm {
    pub const READ: Perm = Perm(0b001);
    pub const WRITE: Perm = Perm(0b010);
    pub const EXEC: Perm = Perm(0b100);
    #[inline]
    pub const fn from_bits(b: u8) -> Perm {
        Perm(b)
    }
    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }
    #[inline]
    pub const fn contains(self, o: Perm) -> bool {
        self.0 & o.0 == o.0
    }
    #[inline]
    pub fn remove(&mut self, o: Perm) {
        self.0 &= !o.0;
    }
    #[inline]
    pub const fn difference(self, o: Perm) -> Perm {
        Perm(self.0 & !o.0)
    }
}

impl core::ops::BitOr for Perm {
    type Output = Perm;
    #[inline]
    fn bitor(self, o: Perm) -> Perm {
        Perm(self.0 | o.0)
    }
}

/// A guest-physical page number (address >> 12).
pub type Pfn = u64;

/// Emitted when a freshly-written page is executed — a generic unpack/decrypt
/// event; the VMM would snapshot the page bytes here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DumpEvent {
    pub pfn: Pfn,
    /// How many distinct writes landed on the page before it was executed.
    pub writes_before_exec: u32,
}

#[derive(Debug, Default, Clone, Copy)]
struct PageState {
    perm: u8,
    dirty_writes: u32,
    seen_exec: bool,
}

/// Tracks per-page W^X state and surfaces unpack (W→X) events.
#[derive(Debug, Default)]
pub struct WxMonitor {
    pages: BTreeMap<Pfn, PageState>,
    dumps: Vec<DumpEvent>,
}

impl WxMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Normalise a requested permission set to satisfy W^X: if both WRITE and
    /// EXEC are requested, EXEC is dropped (write wins — code being produced is
    /// data until it is run). READ is always allowed.
    pub fn enforce(req: Perm) -> Perm {
        let mut p = req | Perm::READ;
        if p.contains(Perm::WRITE) && p.contains(Perm::EXEC) {
            p.remove(Perm::EXEC);
        }
        p
    }

    /// Model a guest write to `pfn`. Marks the page writable (and, per W^X,
    /// non-executable) and counts the write as "dirty" — pending code that has
    /// not yet been executed.
    pub fn on_write(&mut self, pfn: Pfn) {
        let st = self.pages.entry(pfn).or_default();
        st.perm = (Perm::from_bits(st.perm) | Perm::WRITE).bits();
        st.perm = (Perm::from_bits(st.perm).difference(Perm::EXEC)).bits();
        st.dirty_writes = st.dirty_writes.saturating_add(1);
    }

    /// Model a guest instruction fetch from `pfn`. If the page was written since
    /// it was last executed, this is a W→X transition → a [`DumpEvent`] is
    /// recorded and the page flips to execute-only.
    pub fn on_exec(&mut self, pfn: Pfn) -> Option<DumpEvent> {
        let st = self.pages.entry(pfn).or_default();
        let event = if st.dirty_writes > 0 {
            Some(DumpEvent { pfn, writes_before_exec: st.dirty_writes })
        } else {
            None
        };
        st.dirty_writes = 0;
        st.seen_exec = true;
        // execute-only: revoke WRITE, grant EXEC (still readable for the dump).
        st.perm = (Perm::from_bits(st.perm).difference(Perm::WRITE) | Perm::EXEC | Perm::READ).bits();
        if let Some(ev) = event {
            self.dumps.push(ev);
        }
        event
    }

    /// Effective permissions currently mapped for a page (READ if never touched).
    pub fn perms(&self, pfn: Pfn) -> Perm {
        self.pages
            .get(&pfn)
            .map(|s| Perm::from_bits(s.perm) | Perm::READ)
            .unwrap_or(Perm::READ)
    }

    /// All unpack events observed so far, in order.
    pub fn dumps(&self) -> &[DumpEvent] {
        &self.dumps
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforce_is_write_xor_exec() {
        assert!(!WxMonitor::enforce(Perm::WRITE | Perm::EXEC).contains(Perm::EXEC));
        assert!(WxMonitor::enforce(Perm::WRITE | Perm::EXEC).contains(Perm::WRITE));
        assert!(WxMonitor::enforce(Perm::EXEC).contains(Perm::EXEC));
        // read is always granted
        assert!(WxMonitor::enforce(Perm::EXEC).contains(Perm::READ));
    }

    #[test]
    fn write_then_exec_is_an_unpack_event() {
        let mut m = WxMonitor::new();
        m.on_write(0x10);
        m.on_write(0x10);
        let ev = m.on_exec(0x10).expect("W->X must fire a dump");
        assert_eq!(ev.pfn, 0x10);
        assert_eq!(ev.writes_before_exec, 2);
        assert_eq!(m.dumps().len(), 1);
        // after exec the page is X, not W
        assert!(m.perms(0x10).contains(Perm::EXEC));
        assert!(!m.perms(0x10).contains(Perm::WRITE));
    }

    #[test]
    fn pure_code_page_does_not_dump() {
        let mut m = WxMonitor::new();
        assert!(m.on_exec(0x20).is_none()); // never written → normal code
        assert!(m.dumps().is_empty());
    }

    #[test]
    fn rewrite_after_exec_dumps_again() {
        // self-modifying / multi-layer packer: W→X, then W again, then X again.
        let mut m = WxMonitor::new();
        m.on_write(0x30);
        assert!(m.on_exec(0x30).is_some());
        m.on_write(0x30);
        let ev = m.on_exec(0x30).expect("second layer must dump too");
        assert_eq!(ev.writes_before_exec, 1);
        assert_eq!(m.dumps().len(), 2);
    }
}
