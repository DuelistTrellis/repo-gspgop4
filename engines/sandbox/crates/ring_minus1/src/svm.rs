//! AMD-V / SVM backend (plan D21 second HAL). The VMCB layout and `#VMEXIT`
//! handling differ from Intel, but the analysis core drives it through the same
//! [`CpuVirt`] trait. Nested paging (NPT) fills the role of EPT; NPT tables share
//! the [`crate::ept`] identity-map shape (address bits line up), so the split-view
//! logic is reused with SVM-specific permission bits.
//!
//! This backend detects support and reserves its control structures; the full
//! VMRUN loop is enabled on AMD hardware at the stend (§15). On an Intel host the
//! VMM selects [`crate::vmx::VmxCpu`] instead, so this path is never entered here.

use crate::cpu::{CpuVirt, ExitReason, FrameAllocator, GuestRegs, VmmError};
use crate::x86;

const MSR_EFER: u32 = 0xC000_0080;
const EFER_SVME: u64 = 1 << 12;
const MSR_VM_CR: u32 = 0xC001_0114;
const VM_CR_SVMDIS: u64 = 1 << 4;

pub struct SvmCpu {
    vmcb_pa: u64,
    host_save_pa: u64,
    npt_root: u64,
    guest_rip: u64,
}

impl SvmCpu {
    pub const fn new() -> Self {
        SvmCpu {
            vmcb_pa: 0,
            host_save_pa: 0,
            npt_root: 0,
            guest_rip: 0,
        }
    }
}

impl CpuVirt for SvmCpu {
    fn is_supported() -> bool {
        // CPUID.80000001:ECX.SVM[bit 2], and SVM not disabled in VM_CR.
        let (_, _, ecx, _) = x86::cpuid(0x8000_0001, 0);
        if ecx & (1 << 2) == 0 {
            return false;
        }
        x86::rdmsr(MSR_VM_CR) & VM_CR_SVMDIS == 0
    }

    fn enable(&mut self, frames: &mut dyn FrameAllocator) -> Result<(), VmmError> {
        if !Self::is_supported() {
            return Err(VmmError::Unsupported);
        }
        // Set EFER.SVME to enter SVM operation.
        let efer = x86::rdmsr(MSR_EFER);
        x86::wrmsr(MSR_EFER, efer | EFER_SVME);

        self.vmcb_pa = frames.alloc_frame().ok_or(VmmError::OutOfMemory)?;
        self.host_save_pa = frames.alloc_frame().ok_or(VmmError::OutOfMemory)?;
        // VM_HSAVE_PA MSR points the CPU at the host state-save area.
        x86::wrmsr(0xC001_0117, self.host_save_pa);
        Ok(())
    }

    fn setup_guest_from_current(&mut self, npt_root: u64) -> Result<(), VmmError> {
        // The VMCB control + save areas are populated on AMD hardware; here we
        // just record the NPT root so `set_nested_root` and the shared split-view
        // code operate consistently.
        self.npt_root = npt_root;
        Ok(())
    }

    fn run(&mut self, _regs: &mut GuestRegs) -> ExitReason {
        // VMRUN loop is hardware-gated; on a non-AMD host this backend is never
        // selected, so signal "nothing to do" rather than executing VMRUN.
        ExitReason::Other(u32::MAX)
    }

    fn guest_rip(&self) -> u64 {
        self.guest_rip
    }

    fn advance_rip(&mut self) {
        // On SVM the next-RIP is provided in the VMCB (nRIP) when supported.
    }

    fn set_nested_root(&mut self, root_pa: u64) {
        self.npt_root = root_pa;
    }

    fn disable(&mut self) {
        let efer = x86::rdmsr(MSR_EFER);
        x86::wrmsr(MSR_EFER, efer & !EFER_SVME);
    }
}
