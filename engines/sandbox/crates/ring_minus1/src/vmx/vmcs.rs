//! VMCS field encodings (Intel SDM Vol. 3D, Appendix B) and the control-MSR
//! numbers the VMX backend programs. Only the fields the VMM actually touches
//! are listed.

// 16-bit guest/host state selectors.
pub const GUEST_ES_SELECTOR: u64 = 0x0800;
pub const GUEST_CS_SELECTOR: u64 = 0x0802;
pub const GUEST_SS_SELECTOR: u64 = 0x0804;
pub const GUEST_DS_SELECTOR: u64 = 0x0806;
pub const GUEST_FS_SELECTOR: u64 = 0x0808;
pub const GUEST_GS_SELECTOR: u64 = 0x080A;
pub const GUEST_TR_SELECTOR: u64 = 0x080E;
pub const HOST_ES_SELECTOR: u64 = 0x0C00;
pub const HOST_CS_SELECTOR: u64 = 0x0C02;
pub const HOST_SS_SELECTOR: u64 = 0x0C04;
pub const HOST_DS_SELECTOR: u64 = 0x0C06;
pub const HOST_FS_SELECTOR: u64 = 0x0C08;
pub const HOST_GS_SELECTOR: u64 = 0x0C0A;
pub const HOST_TR_SELECTOR: u64 = 0x0C0C;

// 64-bit control fields.
pub const VMCS_LINK_POINTER: u64 = 0x2800;
pub const EPT_POINTER: u64 = 0x201A;

// 32-bit control fields.
pub const PIN_BASED_CTLS: u64 = 0x4000;
pub const PRIMARY_PROC_BASED_CTLS: u64 = 0x4002;
pub const EXCEPTION_BITMAP: u64 = 0x4004;
pub const VM_EXIT_CTLS: u64 = 0x400C;
pub const VM_ENTRY_CTLS: u64 = 0x4012;
pub const SECONDARY_PROC_BASED_CTLS: u64 = 0x401E;

// 32-bit read-only exit info.
pub const VM_EXIT_REASON: u64 = 0x4402;
pub const VM_EXIT_INSTRUCTION_LEN: u64 = 0x440C;
pub const VM_EXIT_QUALIFICATION: u64 = 0x6400;

// Natural / 64-bit guest state.
pub const GUEST_CR0: u64 = 0x6800;
pub const GUEST_CR3: u64 = 0x6802;
pub const GUEST_CR4: u64 = 0x6804;
pub const GUEST_RSP: u64 = 0x681C;
pub const GUEST_RIP: u64 = 0x681E;
pub const GUEST_RFLAGS: u64 = 0x6820;
pub const GUEST_PHYSICAL_ADDRESS: u64 = 0x2400;

// Natural / 64-bit host state.
pub const HOST_CR0: u64 = 0x6C00;
pub const HOST_CR3: u64 = 0x6C02;
pub const HOST_CR4: u64 = 0x6C04;
pub const HOST_RSP: u64 = 0x6C14;
pub const HOST_RIP: u64 = 0x6C16;

// Control MSRs (SDM 24.6.2 / A.3).
pub const IA32_FEATURE_CONTROL: u32 = 0x3A;
pub const IA32_VMX_BASIC: u32 = 0x480;
pub const IA32_VMX_PINBASED_CTLS: u32 = 0x481;
pub const IA32_VMX_PROCBASED_CTLS: u32 = 0x482;
pub const IA32_VMX_EXIT_CTLS: u32 = 0x483;
pub const IA32_VMX_ENTRY_CTLS: u32 = 0x484;
pub const IA32_VMX_PROCBASED_CTLS2: u32 = 0x48B;
pub const IA32_VMX_CR0_FIXED0: u32 = 0x486;
pub const IA32_VMX_CR0_FIXED1: u32 = 0x487;
pub const IA32_VMX_CR4_FIXED0: u32 = 0x488;
pub const IA32_VMX_CR4_FIXED1: u32 = 0x489;
pub const IA32_EFER: u32 = 0xC000_0080;

// IA32_FEATURE_CONTROL bits.
pub const FEATURE_CONTROL_LOCK: u64 = 1 << 0;
pub const FEATURE_CONTROL_VMXON_OUTSIDE_SMX: u64 = 1 << 2;

// Secondary proc-based control bits we care about.
pub const SECONDARY_ENABLE_EPT: u64 = 1 << 1;
pub const SECONDARY_ENABLE_RDTSCP: u64 = 1 << 3;
pub const SECONDARY_ENABLE_VPID: u64 = 1 << 5;
pub const SECONDARY_ENABLE_INVPCID: u64 = 1 << 12;
pub const SECONDARY_ENABLE_VMFUNC: u64 = 1 << 13;
pub const SECONDARY_ENABLE_XSAVES: u64 = 1 << 20;

// VM-exit / VM-entry control bits.
pub const EXIT_HOST_ADDR_SPACE_SIZE: u64 = 1 << 9; // host is 64-bit
pub const ENTRY_IA32E_MODE_GUEST: u64 = 1 << 9; // guest is 64-bit

/// Basic exit reasons (SDM Appendix C) the core normalises.
pub mod exit {
    pub const EXCEPTION_NMI: u32 = 0;
    pub const EXTERNAL_INTERRUPT: u32 = 1;
    pub const TRIPLE_FAULT: u32 = 2;
    pub const CPUID: u32 = 10;
    pub const VMCALL: u32 = 18;
    pub const CR_ACCESS: u32 = 28;
    pub const RDMSR: u32 = 31;
    pub const WRMSR: u32 = 32;
    pub const EPT_VIOLATION: u32 = 48;
    pub const EPT_MISCONFIG: u32 = 49;
    pub const XSETBV: u32 = 55;
}
