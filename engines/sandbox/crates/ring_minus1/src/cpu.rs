//! Backend-independent CPU virtualisation abstraction (plan D21: one `CpuVirt`
//! trait, two HALs — Intel VT-x/EPT and AMD-V/NPT). Every higher-level VMM
//! component (exit handler, altp2m, IPT, snapshots) programs the hardware through
//! this trait so the analysis core works identically on both vendors.

/// Errors that any backend may surface.
#[derive(Debug, Clone, Copy)]
pub enum VmmError {
    /// The CPU does not support hardware virtualisation (VT-x / SVM).
    Unsupported,
    /// IA32_FEATURE_CONTROL is locked with VMXON disabled.
    VmxLocked,
    /// A VMX instruction (VMXON / VMCLEAR / VMPTRLD) returned an error status.
    VmxInstruction(u8),
    /// A VMCS field write failed.
    VmcsField(u64),
    /// The frame allocator ran out of physical pages.
    OutOfMemory,
}

/// Physical-frame allocator supplied by the ring-0 anchor driver.
pub trait FrameAllocator {
    /// Allocate one zeroed 4-KiB frame; return its physical address.
    fn alloc_frame(&mut self) -> Option<u64>;
    /// Map a physical address into a pointer the VMM can dereference (identity or
    /// linear mapping maintained by the anchor).
    unsafe fn phys_to_virt(&self, pa: u64) -> *mut u8;
}

/// Normalised VM-exit reason, backend-independent.
#[derive(Debug, Clone, Copy)]
pub enum ExitReason {
    Cpuid,
    Msr { write: bool },
    VmCall,
    NestedPageFault { gpa: u64, exec: bool },
    CrAccess,
    ExternalInterrupt,
    TripleFault,
    Xsetbv,
    Other(u32),
}

/// What the exit handler tells the run loop to do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitAction {
    /// Re-enter the guest at the (possibly advanced) RIP.
    Resume,
    /// Re-enter the guest without advancing RIP (e.g. after an EPT view switch).
    Retry,
    /// Tear down the VMM and return to the caller.
    Unload,
}

/// Guest general-purpose registers, shared between the VMM and the exit handler.
/// Field order matches the asm save area in `vmx.rs`.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct GuestRegs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
}

/// The backend-agnostic virtualisation interface (D21).
pub trait CpuVirt {
    /// Probe whether this backend's hardware support is present on the current CPU.
    fn is_supported() -> bool
    where
        Self: Sized;

    /// Enter VMX/SVM operation and allocate the control structure (VMXON region +
    /// VMCS, or VMCB + host-save area).
    fn enable(&mut self, frames: &mut dyn FrameAllocator) -> Result<(), VmmError>;

    /// Populate the guest state from the *current* machine state so the running OS
    /// becomes the guest (hyperjack, D18). `eptp` / `npt_root` is the nested
    /// page-table root to install.
    fn setup_guest_from_current(&mut self, eptp: u64) -> Result<(), VmmError>;

    /// Enter the guest and return on the next VM-exit with a normalised reason.
    fn run(&mut self, regs: &mut GuestRegs) -> ExitReason;

    /// The guest RIP at the last exit.
    fn guest_rip(&self) -> u64;

    /// Advance the guest RIP past the faulting instruction (by `exit_instruction_len`).
    fn advance_rip(&mut self);

    /// Swap the nested page-table root (EPT pointer / NPT CR3). Used by altp2m
    /// view-switching and the vmexit handler.
    fn set_nested_root(&mut self, root_pa: u64);

    /// Leave VMX/SVM operation (VMXOFF / clear EFER.SVME).
    fn disable(&mut self);
}
