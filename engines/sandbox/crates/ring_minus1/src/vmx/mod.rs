//! Intel VT-x backend: VMXON, VMCS setup for hyperjacking the running OS (D18),
//! and the VMLAUNCH/VMRESUME loop with a global-asm exit stub that preserves the
//! guest GPRs across each VM-exit.

pub mod vmcs;

use core::arch::global_asm;

use crate::cpu::{CpuVirt, ExitReason, FrameAllocator, GuestRegs, VmmError};
use crate::x86;
use vmcs as f;

/// GPR save area shared with the assembly launch/exit stub. The field order and
/// offsets are hard-coded in the `global_asm!` block below — do not reorder.
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct GuestState {
    rax: u64, // 0x00
    rcx: u64, // 0x08
    rdx: u64, // 0x10
    rbx: u64, // 0x18
    rsp: u64, // 0x20 (unused; guest RSP lives in the VMCS)
    rbp: u64, // 0x28
    rsi: u64, // 0x30
    rdi: u64, // 0x38
    r8: u64,  // 0x40
    r9: u64,  // 0x48
    r10: u64, // 0x50
    r11: u64, // 0x58
    r12: u64, // 0x60
    r13: u64, // 0x68
    r14: u64, // 0x70
    r15: u64, // 0x78
    launched: u64, // 0x80: 0 => VMLAUNCH, 1 => VMRESUME
}

extern "C" {
    /// Enter the guest. Returns 0 on a normal VM-exit, 1 if VMLAUNCH/VMRESUME
    /// itself failed (VM-instruction error). On a normal exit the guest GPRs are
    /// written back into `*state`.
    fn meru_vmx_run(state: *mut GuestState) -> u8;
}

global_asm!(
    r#"
.text
.global meru_vmx_run
meru_vmx_run:
    // rdi = *mut GuestState
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    push rdi                    // [rsp] = state ptr, recovered after exit

    // HOST_RSP -> current rsp (points at the saved state ptr).
    mov rax, 0x6C14
    vmwrite rax, rsp
    // HOST_RIP -> our exit stub.
    lea rax, [rip + meru_vmx_exit]
    mov rbx, 0x6C16
    vmwrite rbx, rax

    // Decide VMLAUNCH vs VMRESUME from state->launched, then load guest GPRs.
    mov rax, [rdi + 0x80]
    push rax                    // stash launched flag

    mov rax, [rdi + 0x00]
    mov rcx, [rdi + 0x08]
    mov rdx, [rdi + 0x10]
    mov rbx, [rdi + 0x18]
    mov rbp, [rdi + 0x28]
    mov rsi, [rdi + 0x30]
    mov r8,  [rdi + 0x40]
    mov r9,  [rdi + 0x48]
    mov r10, [rdi + 0x50]
    mov r11, [rdi + 0x58]
    mov r12, [rdi + 0x60]
    mov r13, [rdi + 0x68]
    mov r14, [rdi + 0x70]
    mov r15, [rdi + 0x78]

    // pop launched flag into a scratch we can test without clobbering guest regs
    xchg rax, [rsp]             // rax = launched, [rsp] = guest rax
    test rax, rax
    mov rax, [rsp]              // restore guest rax
    lea rsp, [rsp + 8]          // discard the scratch slot
    mov rdi, [rdi + 0x38]       // load guest rdi last (frees rdi)
    jnz 2f

    vmlaunch
    jmp 3f
2:
    vmresume
3:
    // Fall-through only if VMLAUNCH/VMRESUME failed to enter the guest.
    lea rsp, [rsp + 8]          // discard saved state ptr
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    mov al, 1
    ret

.global meru_vmx_exit
meru_vmx_exit:
    // On VM-exit the CPU restored rsp = HOST_RSP (points at saved state ptr).
    push rdi                    // save guest rdi
    mov rdi, [rsp + 8]          // state ptr
    mov [rdi + 0x00], rax
    mov [rdi + 0x08], rcx
    mov [rdi + 0x10], rdx
    mov [rdi + 0x18], rbx
    mov [rdi + 0x28], rbp
    mov [rdi + 0x30], rsi
    mov [rdi + 0x40], r8
    mov [rdi + 0x48], r9
    mov [rdi + 0x50], r10
    mov [rdi + 0x58], r11
    mov [rdi + 0x60], r12
    mov [rdi + 0x68], r13
    mov [rdi + 0x70], r14
    mov [rdi + 0x78], r15
    pop rax                     // guest rdi
    mov [rdi + 0x38], rax
    mov qword ptr [rdi + 0x80], 1   // launched = 1

    lea rsp, [rsp + 8]          // discard saved state ptr
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    mov al, 0
    ret
"#
);

/// One logical CPU's VT-x state.
pub struct VmxCpu {
    vmxon_pa: u64,
    vmcs_pa: u64,
    state: GuestState,
    exit_instr_len: u32,
    guest_rip: u64,
}

impl VmxCpu {
    pub const fn new() -> Self {
        VmxCpu {
            vmxon_pa: 0,
            vmcs_pa: 0,
            state: GuestState {
                rax: 0, rcx: 0, rdx: 0, rbx: 0, rsp: 0, rbp: 0, rsi: 0, rdi: 0,
                r8: 0, r9: 0, r10: 0, r11: 0, r12: 0, r13: 0, r14: 0, r15: 0,
                launched: 0,
            },
            exit_instr_len: 0,
            guest_rip: 0,
        }
    }

    /// Apply an MSR's fixed-0/fixed-1 mask to a desired control value: bits that
    /// must be 1 are set, bits that must be 0 are cleared (SDM 31.5.1).
    fn adjust_ctl(desired: u64, cap_msr: u32) -> u64 {
        let cap = x86::rdmsr(cap_msr);
        let allowed0 = cap & 0xFFFF_FFFF;
        let allowed1 = cap >> 32;
        (desired | allowed0) & allowed1
    }
}

impl CpuVirt for VmxCpu {
    fn is_supported() -> bool {
        // CPUID.1:ECX.VMX[bit 5]
        let (_, _, ecx, _) = x86::cpuid(1, 0);
        (ecx & (1 << 5)) != 0
    }

    fn enable(&mut self, frames: &mut dyn FrameAllocator) -> Result<(), VmmError> {
        if !Self::is_supported() {
            return Err(VmmError::Unsupported);
        }

        // Ensure BIOS unlocked VMXON (or lock it ourselves if still unlocked).
        let fc = x86::rdmsr(f::IA32_FEATURE_CONTROL);
        if fc & f::FEATURE_CONTROL_LOCK != 0 {
            if fc & f::FEATURE_CONTROL_VMXON_OUTSIDE_SMX == 0 {
                return Err(VmmError::VmxLocked);
            }
        } else {
            x86::wrmsr(
                f::IA32_FEATURE_CONTROL,
                fc | f::FEATURE_CONTROL_LOCK | f::FEATURE_CONTROL_VMXON_OUTSIDE_SMX,
            );
        }

        // CR0/CR4 must satisfy the VMX fixed-bit requirements before VMXON.
        let cr0 = (x86::read_cr0() | x86::rdmsr(f::IA32_VMX_CR0_FIXED0))
            & x86::rdmsr(f::IA32_VMX_CR0_FIXED1);
        let cr4 = (x86::read_cr4() | x86::rdmsr(f::IA32_VMX_CR4_FIXED0))
            & x86::rdmsr(f::IA32_VMX_CR4_FIXED1);
        unsafe {
            x86::write_cr0(cr0);
            // Set CR4.VMXE (bit 13) on top of the fixed bits.
            x86::write_cr4(cr4 | (1 << 13));
        }

        let vmxon_pa = frames.alloc_frame().ok_or(VmmError::OutOfMemory)?;
        let vmcs_pa = frames.alloc_frame().ok_or(VmmError::OutOfMemory)?;

        // Stamp the VMCS revision id (low 31 bits of IA32_VMX_BASIC) into both.
        let rev = (x86::rdmsr(f::IA32_VMX_BASIC) & 0x7FFF_FFFF) as u32;
        unsafe {
            *(frames.phys_to_virt(vmxon_pa) as *mut u32) = rev;
            *(frames.phys_to_virt(vmcs_pa) as *mut u32) = rev;
        }

        let st = unsafe { x86::vmxon(vmxon_pa) };
        if st != 0 {
            return Err(VmmError::VmxInstruction(st));
        }
        let st = unsafe { x86::vmclear(vmcs_pa) };
        if st != 0 {
            return Err(VmmError::VmxInstruction(st));
        }
        let st = unsafe { x86::vmptrld(vmcs_pa) };
        if st != 0 {
            return Err(VmmError::VmxInstruction(st));
        }

        self.vmxon_pa = vmxon_pa;
        self.vmcs_pa = vmcs_pa;
        Ok(())
    }

    fn setup_guest_from_current(&mut self, eptp: u64) -> Result<(), VmmError> {
        let w = |field: u64, val: u64| -> Result<(), VmmError> {
            let st = unsafe { x86::vmwrite(field, val) };
            if st != 0 {
                Err(VmmError::VmcsField(field))
            } else {
                Ok(())
            }
        };

        // No shadow VMCS.
        w(f::VMCS_LINK_POINTER, u64::MAX)?;

        // Pin / primary / secondary execution controls (EPT + secondary enable).
        let pin = Self::adjust_ctl(0, f::IA32_VMX_PINBASED_CTLS);
        w(f::PIN_BASED_CTLS, pin)?;

        // Primary: activate secondary controls (bit 31).
        let primary = Self::adjust_ctl(1 << 31, f::IA32_VMX_PROCBASED_CTLS);
        w(f::PRIMARY_PROC_BASED_CTLS, primary)?;

        let secondary = Self::adjust_ctl(
            f::SECONDARY_ENABLE_EPT | f::SECONDARY_ENABLE_VPID | f::SECONDARY_ENABLE_RDTSCP,
            f::IA32_VMX_PROCBASED_CTLS2,
        );
        w(f::SECONDARY_PROC_BASED_CTLS, secondary)?;

        w(f::EXCEPTION_BITMAP, 0)?;

        let exit_ctls = Self::adjust_ctl(f::EXIT_HOST_ADDR_SPACE_SIZE, f::IA32_VMX_EXIT_CTLS);
        w(f::VM_EXIT_CTLS, exit_ctls)?;
        let entry_ctls = Self::adjust_ctl(f::ENTRY_IA32E_MODE_GUEST, f::IA32_VMX_ENTRY_CTLS);
        w(f::VM_ENTRY_CTLS, entry_ctls)?;

        w(f::EPT_POINTER, eptp)?;

        // Guest state = current machine state (hyperjack, D18).
        w(f::GUEST_CR0, x86::read_cr0())?;
        w(f::GUEST_CR3, x86::read_cr3())?;
        w(f::GUEST_CR4, x86::read_cr4())?;
        w(f::GUEST_RFLAGS, x86::read_flags())?;
        // RIP/RSP are filled in by the caller right before the first launch via
        // `set_guest_entry`; default to 0 here.
        w(f::GUEST_RIP, 0)?;
        w(f::GUEST_RSP, 0)?;

        // Host state = the VMM.
        w(f::HOST_CR0, x86::read_cr0())?;
        w(f::HOST_CR3, x86::read_cr3())?;
        w(f::HOST_CR4, x86::read_cr4())?;
        let cs = x86::read_cs() as u64;
        w(f::HOST_CS_SELECTOR, cs & 0xF8)?;
        Ok(())
    }

    fn run(&mut self, regs: &mut GuestRegs) -> ExitReason {
        // Sync incoming GPRs into the asm save area.
        self.state.rax = regs.rax;
        self.state.rbx = regs.rbx;
        self.state.rcx = regs.rcx;
        self.state.rdx = regs.rdx;
        self.state.rsi = regs.rsi;
        self.state.rdi = regs.rdi;
        self.state.rbp = regs.rbp;
        self.state.r8 = regs.r8;
        self.state.r9 = regs.r9;
        self.state.r10 = regs.r10;
        self.state.r11 = regs.r11;
        self.state.r12 = regs.r12;
        self.state.r13 = regs.r13;
        self.state.r14 = regs.r14;
        self.state.r15 = regs.r15;

        let failed = unsafe { meru_vmx_run(&mut self.state as *mut GuestState) };

        // Sync back.
        regs.rax = self.state.rax;
        regs.rbx = self.state.rbx;
        regs.rcx = self.state.rcx;
        regs.rdx = self.state.rdx;
        regs.rsi = self.state.rsi;
        regs.rdi = self.state.rdi;
        regs.rbp = self.state.rbp;
        regs.r8 = self.state.r8;
        regs.r9 = self.state.r9;
        regs.r10 = self.state.r10;
        regs.r11 = self.state.r11;
        regs.r12 = self.state.r12;
        regs.r13 = self.state.r13;
        regs.r14 = self.state.r14;
        regs.r15 = self.state.r15;

        if failed != 0 {
            return ExitReason::TripleFault;
        }

        self.guest_rip = unsafe { x86::vmread(f::GUEST_RIP) };
        self.exit_instr_len = unsafe { x86::vmread(f::VM_EXIT_INSTRUCTION_LEN) } as u32;
        let reason = (unsafe { x86::vmread(f::VM_EXIT_REASON) } & 0xFFFF) as u32;

        match reason {
            r if r == f::exit::CPUID => ExitReason::Cpuid,
            r if r == f::exit::RDMSR => ExitReason::Msr { write: false },
            r if r == f::exit::WRMSR => ExitReason::Msr { write: true },
            r if r == f::exit::VMCALL => ExitReason::VmCall,
            r if r == f::exit::CR_ACCESS => ExitReason::CrAccess,
            r if r == f::exit::EXTERNAL_INTERRUPT => ExitReason::ExternalInterrupt,
            r if r == f::exit::TRIPLE_FAULT => ExitReason::TripleFault,
            r if r == f::exit::XSETBV => ExitReason::Xsetbv,
            r if r == f::exit::EPT_VIOLATION => {
                let gpa = unsafe { x86::vmread(f::GUEST_PHYSICAL_ADDRESS) };
                let qual = unsafe { x86::vmread(f::VM_EXIT_QUALIFICATION) };
                ExitReason::NestedPageFault {
                    gpa,
                    exec: (qual & (1 << 2)) != 0,
                }
            }
            other => ExitReason::Other(other),
        }
    }

    fn guest_rip(&self) -> u64 {
        self.guest_rip
    }

    fn advance_rip(&mut self) {
        let next = self.guest_rip + self.exit_instr_len as u64;
        unsafe {
            x86::vmwrite(f::GUEST_RIP, next);
        }
        self.guest_rip = next;
    }

    fn set_nested_root(&mut self, root_pa: u64) {
        // Preserve the low config bits of the current EPTP, swap the PML4 frame.
        let cur = unsafe { x86::vmread(f::EPT_POINTER) };
        let eptp = (cur & 0xFFF) | (root_pa & !0xFFF);
        unsafe {
            x86::vmwrite(f::EPT_POINTER, eptp);
            x86::invept(2, 0); // type 2 = global invalidation
        }
    }

    fn disable(&mut self) {
        unsafe {
            x86::vmxoff();
        }
    }
}
