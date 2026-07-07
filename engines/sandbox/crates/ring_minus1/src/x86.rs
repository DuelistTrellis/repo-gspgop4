//! Thin wrappers over the x86-64 instructions the VMM needs (MSRs, control
//! registers, CPUID, and the raw VMX opcodes). Everything here is `unsafe` by
//! nature; callers must uphold the documented preconditions.

use core::arch::asm;

/// Read a model-specific register.
#[inline]
pub fn rdmsr(msr: u32) -> u64 {
    let (hi, lo): (u32, u32);
    unsafe {
        asm!("rdmsr", in("ecx") msr, out("edx") hi, out("eax") lo, options(nomem, nostack, preserves_flags));
    }
    ((hi as u64) << 32) | (lo as u64)
}

/// Write a model-specific register.
#[inline]
pub fn wrmsr(msr: u32, value: u64) {
    let lo = value as u32;
    let hi = (value >> 32) as u32;
    unsafe {
        asm!("wrmsr", in("ecx") msr, in("edx") hi, in("eax") lo, options(nomem, nostack, preserves_flags));
    }
}

/// `CPUID` leaf/subleaf → (eax, ebx, ecx, edx).
#[inline]
pub fn cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let (a, b, c, d): (u32, u32, u32, u32);
    unsafe {
        asm!(
            "push rbx",
            "cpuid",
            "mov {ebx:e}, ebx",
            "pop rbx",
            ebx = out(reg) b,
            inout("eax") leaf => a,
            inout("ecx") subleaf => c,
            out("edx") d,
            options(nostack, preserves_flags),
        );
    }
    (a, b, c, d)
}

macro_rules! read_cr {
    ($name:ident, $reg:literal) => {
        #[inline]
        pub fn $name() -> u64 {
            let v: u64;
            unsafe { asm!(concat!("mov {}, ", $reg), out(reg) v, options(nomem, nostack, preserves_flags)); }
            v
        }
    };
}
macro_rules! write_cr {
    ($name:ident, $reg:literal) => {
        #[inline]
        pub unsafe fn $name(v: u64) {
            asm!(concat!("mov ", $reg, ", {}"), in(reg) v, options(nomem, nostack, preserves_flags));
        }
    };
}

read_cr!(read_cr0, "cr0");
read_cr!(read_cr3, "cr3");
read_cr!(read_cr4, "cr4");
write_cr!(write_cr0, "cr0");
write_cr!(write_cr4, "cr4");

/// Read the current code-segment selector.
#[inline]
pub fn read_cs() -> u16 {
    let v: u16;
    unsafe { asm!("mov {:x}, cs", out(reg) v, options(nomem, nostack, preserves_flags)); }
    v
}

#[inline]
pub fn read_flags() -> u64 {
    let v: u64;
    unsafe { asm!("pushfq; pop {}", out(reg) v, options(nomem, preserves_flags)); }
    v
}

// ---------------------------------------------------------------------------
// Raw VMX opcodes. These return the CF/ZF-encoded status (see SDM 30.2):
//   0 = VMsucceed, 1 = VMfailInvalid, 2 = VMfailValid.
// ---------------------------------------------------------------------------

#[inline]
fn vmx_status(cf: u64, zf: u64) -> u8 {
    if cf != 0 {
        1
    } else if zf != 0 {
        2
    } else {
        0
    }
}

/// Enter VMX operation. `pa` is the physical address of a VMXON region whose
/// first dword is the VMCS revision id.
#[inline]
pub unsafe fn vmxon(pa: u64) -> u8 {
    let flags: u64;
    asm!(
        "vmxon [{pa}]",
        "pushfq",
        "pop {flags}",
        pa = in(reg) &pa,
        flags = out(reg) flags,
        options(nostack),
    );
    // CF and ZF live in RFLAGS; decode both from the same read.
    let cfb = flags & 1;
    let zfb = (flags >> 6) & 1;
    vmx_status(cfb, zfb)
}

#[inline]
pub unsafe fn vmxoff() {
    asm!("vmxoff", options(nostack));
}

/// Make `pa` the current-VMCS pointer (VMPTRLD).
#[inline]
pub unsafe fn vmptrld(pa: u64) -> u8 {
    let flags: u64;
    asm!(
        "vmptrld [{pa}]",
        "pushfq",
        "pop {flags}",
        pa = in(reg) &pa,
        flags = out(reg) flags,
        options(nostack),
    );
    vmx_status(flags & 1, (flags >> 6) & 1)
}

/// Initialise a VMCS region (VMCLEAR).
#[inline]
pub unsafe fn vmclear(pa: u64) -> u8 {
    let flags: u64;
    asm!(
        "vmclear [{pa}]",
        "pushfq",
        "pop {flags}",
        pa = in(reg) &pa,
        flags = out(reg) flags,
        options(nostack),
    );
    vmx_status(flags & 1, (flags >> 6) & 1)
}

/// Read a VMCS field.
#[inline]
pub unsafe fn vmread(field: u64) -> u64 {
    let value: u64;
    asm!("vmread {val}, {field}", val = out(reg) value, field = in(reg) field, options(nomem, nostack));
    value
}

/// Write a VMCS field; returns the VMX status.
#[inline]
pub unsafe fn vmwrite(field: u64, value: u64) -> u8 {
    let flags: u64;
    asm!(
        "vmwrite {field}, {val}",
        "pushfq",
        "pop {flags}",
        field = in(reg) field,
        val = in(reg) value,
        flags = out(reg) flags,
        options(nostack),
    );
    vmx_status(flags & 1, (flags >> 6) & 1)
}

/// Invalidate cached EPT mappings (INVEPT).
#[inline]
pub unsafe fn invept(kind: u64, eptp: u64) {
    #[repr(C, align(16))]
    struct Descriptor {
        eptp: u64,
        reserved: u64,
    }
    let desc = Descriptor { eptp, reserved: 0 };
    asm!("invept {kind}, [{desc}]", kind = in(reg) kind, desc = in(reg) &desc, options(nostack));
}
