//! OEP heuristics + page execution-density phase detector — Masterplan v8.0
//! Phase D0 ("Agnostic Extraction"), in a host-testable form.
//!
//! A signatureless way to know *when* a packer has finished unpacking and jumped
//! to the Original Entry Point (OEP), without knowing the packer:
//!
//!   * **Execution density.** During unpacking, the guest keeps executing pages
//!     it just wrote (self-generated code). We track the ratio of "executes of a
//!     freshly-written page" to total executes. While it stays high we are still
//!     unpacking.
//!   * **Phase transition.** When that density collapses toward zero *and*
//!     control lands on a canonical function prologue (`push rbp; mov rbp,rsp`
//!     or `sub rsp, imm`), the sample has switched from "producing code" to
//!     "running normal code" — that landing site is the OEP candidate. The VMM
//!     snapshots there.
//!
//! The hardware path counts EPT exec-violations in `ring_minus1`; this is the
//! same heuristic in ordinary Rust so it is unit-tested on any host.

use crate::wx::Pfn;

/// Recognise a standard x86/x64 function prologue at the start of `code`.
/// Deliberately conservative — these are the shapes real compilers emit at an
/// entry point, which packers do not while spinning in a decrypt loop.
pub fn is_prologue(code: &[u8]) -> bool {
    match code {
        // push rbp/ebp ; mov rbp,rsp   (55 48 89 EC  or  55 89 E5)
        [0x55, 0x48, 0x89, 0xEC, ..] => true,
        [0x55, 0x48, 0x8B, 0xEC, ..] => true,
        [0x55, 0x89, 0xE5, ..] => true,
        // sub rsp, imm8 / imm32   (48 83 EC ..  /  48 81 EC ..)
        [0x48, 0x83, 0xEC, ..] => true,
        [0x48, 0x81, 0xEC, ..] => true,
        // endbr64 (F3 0F 1E FA) — CET-instrumented entry
        [0xF3, 0x0F, 0x1E, 0xFA, ..] => true,
        _ => false,
    }
}

/// The OEP candidate, emitted once the unpack→execute phase transition is seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OepEvent {
    pub pfn: Pfn,
    /// Execution density (×1000) at the moment of transition; low = clean code.
    pub density_milli: u32,
}

/// Sliding-window detector over a stream of instruction fetches.
#[derive(Debug)]
pub struct OepDetector {
    window: usize,
    recent_fresh: std::collections::VecDeque<bool>,
    fresh_in_window: usize,
    total_execs: u64,
    total_fresh: u64,
    unpack_seen: bool,
    oep: Option<OepEvent>,
    /// Density (milli) must fall to/below this to count as "clean phase".
    clean_threshold_milli: u32,
}

impl Default for OepDetector {
    fn default() -> Self {
        Self::new(16)
    }
}

impl OepDetector {
    pub fn new(window: usize) -> Self {
        OepDetector {
            window: window.max(1),
            recent_fresh: std::collections::VecDeque::new(),
            fresh_in_window: 0,
            total_execs: 0,
            total_fresh: 0,
            unpack_seen: false,
            oep: None,
            clean_threshold_milli: 125, // 12.5% of the window still fresh
        }
    }

    fn push_sample(&mut self, fresh: bool) {
        if self.recent_fresh.len() == self.window
            && self.recent_fresh.pop_front() == Some(true)
        {
            self.fresh_in_window -= 1;
        }
        self.recent_fresh.push_back(fresh);
        if fresh {
            self.fresh_in_window += 1;
        }
    }

    /// Current execution density over the sliding window, in per-mille.
    pub fn density_milli(&self) -> u32 {
        if self.recent_fresh.is_empty() {
            return 0;
        }
        (self.fresh_in_window as u32 * 1000) / self.recent_fresh.len() as u32
    }

    /// Feed one instruction fetch. `fresh` = the page was written since it was
    /// last executed (an unpacking step); `code` = the bytes about to execute.
    /// Returns the OEP event the first time the phase transition is detected.
    pub fn on_exec(&mut self, pfn: Pfn, fresh: bool, code: &[u8]) -> Option<OepEvent> {
        self.total_execs += 1;
        if fresh {
            self.total_fresh += 1;
            self.unpack_seen = true;
        }
        self.push_sample(fresh);

        if self.oep.is_none()
            && self.unpack_seen
            && !fresh
            && self.density_milli() <= self.clean_threshold_milli
            && is_prologue(code)
        {
            let ev = OepEvent { pfn, density_milli: self.density_milli() };
            self.oep = Some(ev);
            return Some(ev);
        }
        None
    }

    /// The detected OEP, if any.
    pub fn oep(&self) -> Option<OepEvent> {
        self.oep
    }

    /// Overall fraction of executes that ran freshly-written code (×1000).
    pub fn overall_density_milli(&self) -> u32 {
        if self.total_execs == 0 {
            return 0;
        }
        (self.total_fresh as u32 * 1000) / self.total_execs as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROLOGUE: &[u8] = &[0x55, 0x48, 0x89, 0xEC, 0x90];
    const NOT_PROLOGUE: &[u8] = &[0xEB, 0xFE];

    #[test]
    fn detects_prologues() {
        assert!(is_prologue(PROLOGUE));
        assert!(is_prologue(&[0x48, 0x83, 0xEC, 0x20]));
        assert!(is_prologue(&[0xF3, 0x0F, 0x1E, 0xFA, 0x55]));
        assert!(!is_prologue(NOT_PROLOGUE));
        assert!(!is_prologue(&[]));
    }

    #[test]
    fn finds_oep_after_unpacking_settles() {
        let mut d = OepDetector::new(8);
        // Unpack loop: many fresh-page executes (density high), non-prologue code.
        for i in 0..40 {
            assert!(d.on_exec(0x9000 + i, true, NOT_PROLOGUE).is_none());
        }
        assert!(d.density_milli() > 900);
        // Clean phase: stable-page executes; density decays over the window.
        for _ in 0..8 {
            d.on_exec(0x1000, false, NOT_PROLOGUE);
        }
        // Now land on a prologue → OEP.
        let ev = d.on_exec(0x1000, false, PROLOGUE).expect("OEP must be found");
        assert_eq!(ev.pfn, 0x1000);
        assert!(ev.density_milli <= 125);
    }

    #[test]
    fn no_oep_without_prior_unpacking() {
        // A plain program that never self-modifies has no unpack phase → no OEP.
        let mut d = OepDetector::new(8);
        for _ in 0..20 {
            assert!(d.on_exec(0x1000, false, PROLOGUE).is_none());
        }
        assert!(d.oep().is_none());
    }

    #[test]
    fn no_oep_while_density_high() {
        let mut d = OepDetector::new(8);
        // Even hitting a prologue mid-unpack must not fire while density is high.
        for i in 0..8 {
            d.on_exec(0x9000 + i, true, NOT_PROLOGUE);
        }
        assert!(d.on_exec(0x9100, true, PROLOGUE).is_none());
    }
}
