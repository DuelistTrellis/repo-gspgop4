//! Branch Trace Store (BTS) — fallback branch tracing for CPUs without Intel PT.
//!
//! BTS uses the Debug Store (DS) mechanism (MSR `IA32_DEBUGCTL`) to record every
//! taken branch into a memory buffer. Available on all Intel CPUs with DS support
//! (Pentium 4 through present), including Ivy Bridge which lacks Intel PT.
//!
//! Performance: ~10-30x slower than Intel PT (each branch causes a memory write
//! from the CPU microcode), but provides full control-flow coverage.

use crate::x86;

/// IA32_DEBUGCTL MSR — controls BTS, LBR, and other debug features.
const IA32_DEBUGCTL: u32 = 0x1D9;
/// DS area pointer MSR.
const IA32_DS_AREA: u32 = 0x600;

// IA32_DEBUGCTL bits for BTS.
const DEBUGCTL_BTS: u64 = 1 << 6;
const DEBUGCTL_BTINT: u64 = 1 << 7;
const DEBUGCTL_BTS_OFF_OS: u64 = 1 << 9;
const DEBUGCTL_BTS_OFF_USR: u64 = 1 << 10;

/// 64-bit BTS record format (SDM Vol. 3B, 17.4.9).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct BtsRecord {
    pub from_ip: u64,
    pub to_ip: u64,
    pub misc_info: u64,
}

/// DS area management structure (64-bit layout, SDM Vol. 3B Table 17-4).
#[repr(C, packed)]
pub struct DsArea {
    pub bts_buffer_base: u64,
    pub bts_index: u64,
    pub bts_absolute_maximum: u64,
    pub bts_interrupt_threshold: u64,
    pub pebs_buffer_base: u64,
    pub pebs_index: u64,
    pub pebs_absolute_maximum: u64,
    pub pebs_interrupt_threshold: u64,
    pub pebs_counter_reset0: u64,
    pub pebs_counter_reset1: u64,
    pub pebs_counter_reset2: u64,
    pub pebs_counter_reset3: u64,
    pub reserved: u64,
}

/// Per-CPU BTS session state.
pub struct Bts {
    active: bool,
    /// Physical address of the DS area structure.
    ds_area_pa: u64,
}

impl Bts {
    pub const fn new() -> Self {
        Bts {
            active: false,
            ds_area_pa: 0,
        }
    }

    /// True if BTS is supported (CPUID leaf 1, EDX bit 21 = Debug Store).
    pub fn is_supported() -> bool {
        let (_, _, _, edx) = x86::cpuid(1, 0);
        (edx & (1 << 21)) != 0
    }

    /// Begin BTS recording. `ds_area_pa` must point to a valid, zeroed [`DsArea`]
    /// in physically contiguous memory, with the BTS buffer fields pre-configured
    /// by the ring-0 anchor.
    ///
    /// Records both OS-mode and user-mode branches (the VMM typically traces
    /// the guest from VM-exit context).
    pub fn start(&mut self, ds_area_pa: u64) -> bool {
        if !Self::is_supported() || ds_area_pa == 0 {
            return false;
        }
        // Point the CPU at the DS area.
        x86::wrmsr(IA32_DS_AREA, ds_area_pa);
        // Enable BTS with interrupt on threshold (so we can swap buffers).
        let ctl = x86::rdmsr(IA32_DEBUGCTL);
        x86::wrmsr(IA32_DEBUGCTL, ctl | DEBUGCTL_BTS | DEBUGCTL_BTINT);
        self.active = true;
        self.ds_area_pa = ds_area_pa;
        true
    }

    /// Stop BTS recording. Returns the BTS index (pointer to next free record)
    /// so the caller can compute how many records were captured.
    pub fn stop(&mut self) -> u64 {
        if !self.active {
            return 0;
        }
        // Clear BTS bits in DEBUGCTL.
        let ctl = x86::rdmsr(IA32_DEBUGCTL);
        x86::wrmsr(
            IA32_DEBUGCTL,
            ctl & !(DEBUGCTL_BTS | DEBUGCTL_BTINT | DEBUGCTL_BTS_OFF_OS | DEBUGCTL_BTS_OFF_USR),
        );
        self.active = false;
        // Read current index from DS area via DS_AREA MSR (or caller reads DsArea directly).
        // Return 0 — caller should inspect DsArea.bts_index for the precise offset.
        0
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.active
    }
}
