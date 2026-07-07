//! MeruVmm — the MeruDevTools ring -1 hypervisor core (plan §7).
//!
//! `no_std`, dependency-free, vendor-agnostic (Intel VT-x/EPT and AMD-V/NPT behind
//! one [`cpu::CpuVirt`] HAL, D21). It is loaded by the ring-0 "anchor" driver
//! (D17), which owns physical memory and calls the C-ABI entry points below to
//! hyperjack the running OS (D18), install altp2m split-view hooks (D24), drive
//! Intel-PT coverage (D25), do agentless VMI (D02/D10), and take guest snapshots.
//!
//! This crate never builds for the host triple — see `Cargo.toml` / `README.md`.

#![no_std]
#![allow(clippy::missing_safety_doc)]

pub mod altp2m;
pub mod bts;
pub mod caps;
pub mod cpu;
pub mod ept;
pub mod fuzz;
pub mod ipt;
pub mod snapshot;
pub mod svm;
pub mod ttd;
pub mod vmcall;
pub mod vmexit;
pub mod vmi;
pub mod vmx;
pub mod x86;

use core::ffi::c_void;

use altp2m::Altp2m;
use bts::Bts;
use caps::CpuCaps;
use cpu::{CpuVirt, ExitAction, ExitReason, FrameAllocator, GuestRegs};
use ept::Ept;
use fuzz::FuzzSession;
use ipt::Ipt;
use snapshot::SnapshotStore;
use svm::SvmCpu;
use ttd::Ttd;
use vmexit::ExitCtx;
use vmx::VmxCpu;

// ---------------------------------------------------------------------------
// Host services (provided by the ring-0 anchor) as a C-ABI vtable.
// ---------------------------------------------------------------------------

/// Callbacks the ring-0 driver hands to the VMM so it can obtain and address
/// physical frames without knowing anything about the OS memory manager.
#[repr(C)]
pub struct MeruVmmHost {
    pub ctx: *mut c_void,
    /// Allocate one zeroed 4-KiB frame; return its physical address (0 == fail).
    pub alloc_frame: extern "C" fn(*mut c_void) -> u64,
    /// Map a physical address to a pointer the VMM can dereference.
    pub phys_to_virt: extern "C" fn(*mut c_void, u64) -> *mut u8,
}

/// Adapts [`MeruVmmHost`] to the internal [`FrameAllocator`] trait.
struct FfiAllocator {
    host: MeruVmmHost,
}

impl FrameAllocator for FfiAllocator {
    fn alloc_frame(&mut self) -> Option<u64> {
        let pa = (self.host.alloc_frame)(self.host.ctx);
        if pa == 0 {
            None
        } else {
            Some(pa)
        }
    }
    unsafe fn phys_to_virt(&self, pa: u64) -> *mut u8 {
        (self.host.phys_to_virt)(self.host.ctx, pa)
    }
}

/// Which vendor backend is live.
enum Backend {
    Vmx(VmxCpu),
    Svm(SvmCpu),
}

/// The assembled hypervisor for one logical CPU.
pub struct Vmm {
    backend: Backend,
    caps: CpuCaps,
    altp2m: Altp2m,
    ipt: Ipt,
    bts: Bts,
    snapshots: SnapshotStore,
    fuzz: FuzzSession,
    ttd: Ttd,
    frames: FfiAllocator,
}

/// Status codes returned across the C ABI.
pub const MERU_VMM_OK: i32 = 0;
pub const MERU_VMM_ERR_UNSUPPORTED: i32 = -1;
pub const MERU_VMM_ERR_NOMEM: i32 = -2;
pub const MERU_VMM_ERR_VMX: i32 = -3;
pub const MERU_VMM_ERR_STATE: i32 = -4;

// A single-CPU singleton. Multi-processor bring-up (one Vmm per logical CPU,
// IPI'd from the anchor) is wired on the stend; the structure is per-CPU-ready.
static mut VMM: Option<Vmm> = None;

/// Bring up the VMM on the current CPU and hyperjack the running OS.
///
/// # Safety
/// `host` must point to a valid, live [`MeruVmmHost`]; called at PASSIVE/DISPATCH
/// with the target CPU affinitised by the ring-0 anchor.
#[no_mangle]
pub unsafe extern "C" fn meru_vmm_start(host: *const MeruVmmHost) -> i32 {
    if host.is_null() {
        return MERU_VMM_ERR_STATE;
    }
    let host = MeruVmmHost {
        ctx: (*host).ctx,
        alloc_frame: (*host).alloc_frame,
        phys_to_virt: (*host).phys_to_virt,
    };
    let mut frames = FfiAllocator { host };

    // Pick a backend by CPU vendor/features.
    let mut backend = if VmxCpu::is_supported() {
        Backend::Vmx(VmxCpu::new())
    } else if SvmCpu::is_supported() {
        Backend::Svm(SvmCpu::new())
    } else {
        return MERU_VMM_ERR_UNSUPPORTED;
    };

    // Enter VMX/SVM operation and allocate control structures.
    let enable_res = match &mut backend {
        Backend::Vmx(c) => c.enable(&mut frames),
        Backend::Svm(c) => c.enable(&mut frames),
    };
    if let Err(e) = enable_res {
        return err_to_code(e);
    }

    // Detect CPU capabilities at VMM start time.
    let caps = CpuCaps::detect();

    // Identity-map 512 GiB of guest-physical space for the default (read) view.
    let base_ept = match Ept::identity(&mut frames, 512) {
        Ok(e) => e,
        Err(e) => return err_to_code(e),
    };
    let eptp = base_ept.eptp();
    // Use runtime-detected VMFUNC capability instead of direct MSR read.
    let altp2m = Altp2m::new(base_ept, caps.vmfunc);

    // Configure the guest to be the current machine state (hyperjack).
    let setup = match &mut backend {
        Backend::Vmx(c) => c.setup_guest_from_current(eptp),
        Backend::Svm(c) => c.setup_guest_from_current(eptp),
    };
    if let Err(e) = setup {
        return err_to_code(e);
    }

    VMM = Some(Vmm {
        backend,
        caps,
        altp2m,
        ipt: Ipt::new(),
        bts: Bts::new(),
        snapshots: SnapshotStore::new(),
        fuzz: FuzzSession::new(),
        ttd: Ttd::new(),
        frames,
    });
    MERU_VMM_OK
}

/// Run the guest until a hypercall requests unload (or a fatal exit). Returns the
/// number of VM-exits serviced, or a negative status.
///
/// # Safety
/// Must be called after a successful [`meru_vmm_start`] on the same CPU.
#[no_mangle]
pub unsafe extern "C" fn meru_vmm_run() -> i64 {
    let vmm = match (*core::ptr::addr_of_mut!(VMM)).as_mut() {
        Some(v) => v,
        None => return MERU_VMM_ERR_STATE as i64,
    };

    let mut regs = GuestRegs::default();
    let mut exits: i64 = 0;

    loop {
        let reason = match &mut vmm.backend {
            Backend::Vmx(c) => c.run(&mut regs),
            Backend::Svm(c) => c.run(&mut regs),
        };
        exits += 1;

        // AMD stub signals "not driving" with Other(MAX); stop cleanly.
        if let ExitReason::Other(code) = reason {
            if code == u32::MAX {
                break;
            }
        }

        let mut ctx = ExitCtx {
            altp2m: &mut vmm.altp2m,
            ipt: &mut vmm.ipt,
            snapshots: &mut vmm.snapshots,
            fuzz: &mut vmm.fuzz,
            ttd: &mut vmm.ttd,
            frames: &mut vmm.frames,
            unload_requested: false,
        };
        let action = match &mut vmm.backend {
            Backend::Vmx(c) => vmexit::dispatch(c, &mut regs, reason, &mut ctx),
            Backend::Svm(c) => vmexit::dispatch(c, &mut regs, reason, &mut ctx),
        };
        match action {
            ExitAction::Resume | ExitAction::Retry => continue,
            ExitAction::Unload => break,
        }
    }
    exits
}

/// Leave VMX/SVM operation and drop the VMM.
///
/// # Safety
/// Call once, after [`meru_vmm_run`] returns, on the same CPU.
#[no_mangle]
pub unsafe extern "C" fn meru_vmm_stop() -> i32 {
    if let Some(vmm) = (*core::ptr::addr_of_mut!(VMM)).as_mut() {
        match &mut vmm.backend {
            Backend::Vmx(c) => c.disable(),
            Backend::Svm(c) => c.disable(),
        }
        VMM = None;
        MERU_VMM_OK
    } else {
        MERU_VMM_ERR_STATE
    }
}

fn err_to_code(e: cpu::VmmError) -> i32 {
    match e {
        cpu::VmmError::Unsupported | cpu::VmmError::VmxLocked => MERU_VMM_ERR_UNSUPPORTED,
        cpu::VmmError::OutOfMemory => MERU_VMM_ERR_NOMEM,
        cpu::VmmError::VmxInstruction(_) | cpu::VmmError::VmcsField(_) => MERU_VMM_ERR_VMX,
    }
}

/// Query the detected CPU capabilities (available after `meru_vmm_start`).
///
/// # Safety
/// Must be called after a successful [`meru_vmm_start`].
#[no_mangle]
pub unsafe extern "C" fn meru_vmm_caps() -> *const CpuCaps {
    match (*core::ptr::addr_of_mut!(VMM)).as_ref() {
        Some(vmm) => &vmm.caps as *const CpuCaps,
        None => core::ptr::null(),
    }
}

/// `no_std` requires a panic handler. A ring -1 panic is unrecoverable (we are the
/// most-privileged code on the box), so we halt this CPU rather than risk resuming
/// a half-torn-down guest.
#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        unsafe {
            core::arch::asm!("cli", "hlt", options(nomem, nostack));
        }
    }
}
