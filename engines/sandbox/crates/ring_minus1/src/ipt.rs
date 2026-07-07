//! Intel Processor Trace (Intel-PT) control (plan §7 / D25: coverage feedback for
//! snapshot-fuzzing). We program the trace MSRs to capture the guest's control
//! flow into a physically-contiguous ToPA (Table of Physical Addresses) region
//! supplied by the ring-0 anchor, decode is done later in ring 3.

use crate::x86;

// Intel-PT MSRs (SDM Vol. 4).
const IA32_RTIT_CTL: u32 = 0x570;
const IA32_RTIT_STATUS: u32 = 0x571;
const IA32_RTIT_OUTPUT_BASE: u32 = 0x560;
const IA32_RTIT_OUTPUT_MASK_PTRS: u32 = 0x561;

// IA32_RTIT_CTL bits.
const RTIT_CTL_TRACEEN: u64 = 1 << 0;
const RTIT_CTL_OS: u64 = 1 << 2;
const RTIT_CTL_USER: u64 = 1 << 3;
const RTIT_CTL_BRANCH_EN: u64 = 1 << 13;
const RTIT_CTL_TOPA: u64 = 1 << 8;

/// Per-CPU Intel-PT session state.
pub struct Ipt {
    active: bool,
    topa_pa: u64,
}

impl Ipt {
    pub const fn new() -> Self {
        Ipt {
            active: false,
            topa_pa: 0,
        }
    }

    /// True if CPUID reports Intel-PT (CPUID.(EAX=7,ECX=0):EBX.bit25).
    pub fn is_supported() -> bool {
        let (_, ebx, _, _) = x86::cpuid(7, 0);
        (ebx & (1 << 25)) != 0
    }

    /// Begin tracing branch packets into the ToPA table at `topa_pa`.
    pub fn start(&mut self, topa_pa: u64) -> bool {
        if !Self::is_supported() {
            return false;
        }
        // Disable first so OUTPUT_BASE can be reprogrammed safely.
        x86::wrmsr(IA32_RTIT_CTL, 0);
        x86::wrmsr(IA32_RTIT_STATUS, 0);
        x86::wrmsr(IA32_RTIT_OUTPUT_BASE, topa_pa);
        x86::wrmsr(IA32_RTIT_OUTPUT_MASK_PTRS, 0);
        let ctl = RTIT_CTL_TRACEEN
            | RTIT_CTL_OS
            | RTIT_CTL_USER
            | RTIT_CTL_BRANCH_EN
            | RTIT_CTL_TOPA;
        x86::wrmsr(IA32_RTIT_CTL, ctl);
        self.active = true;
        self.topa_pa = topa_pa;
        true
    }

    /// Stop tracing; returns the ToPA write-offset (bytes captured this session).
    pub fn stop(&mut self) -> u64 {
        if !self.active {
            return 0;
        }
        x86::wrmsr(IA32_RTIT_CTL, 0);
        self.active = false;
        // OUTPUT_MASK_PTRS[63:32] holds the current table/output offset.
        x86::rdmsr(IA32_RTIT_OUTPUT_MASK_PTRS) >> 32
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.active
    }
}
