//! Host capability detection (plan D08: `meru_caps_json` is the single source of
//! truth about the hardware/OS). The GUI greys out unavailable paths and the core
//! picks a fast path (altp2m) or a fallback from this.
//!
//! What ring 3 can and cannot see: `CPUID` gives us the CPU vendor, the VMX
//! (Intel) / SVM (AMD) feature bits, and the Intel-PT bit. It does *not* expose
//! whether EPT/NPT is enabled — that requires reading VMX-capability MSRs from
//! ring 0. We therefore report EPT/NPT as "implied by VMX/SVM" and leave the
//! authoritative probe to the ring-0 driver, noting so in `detail`.

use meru_abi::HostCaps;

pub fn detect() -> HostCaps {
    let mut caps = HostCaps {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        ..Default::default()
    };

    #[cfg(target_arch = "x86_64")]
    {
        detect_x86(&mut caps);
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        caps.detail = "cpuid virtualization probe only implemented for x86_64".into();
    }

    #[cfg(windows)]
    detect_windows(&mut caps);

    caps
}

#[cfg(target_arch = "x86_64")]
fn detect_x86(caps: &mut HostCaps) {
    use core::arch::x86_64::{__cpuid, __cpuid_count};

    // Vendor string from leaf 0 (EBX,EDX,ECX).
    let leaf0 = __cpuid(0);
    let max_leaf = leaf0.eax;
    let mut vendor = Vec::with_capacity(12);
    for reg in [leaf0.ebx, leaf0.edx, leaf0.ecx] {
        vendor.extend_from_slice(&reg.to_le_bytes());
    }
    caps.cpu_vendor = String::from_utf8_lossy(&vendor).trim_end_matches('\0').to_string();

    // Leaf 1: ECX bit 5 = VMX (Intel VT-x).
    if max_leaf >= 1 {
        let l1 = __cpuid(1);
        caps.vmx = (l1.ecx & (1 << 5)) != 0;
    }

    // Extended leaf 0x8000_0001: ECX bit 2 = SVM (AMD-V).
    let ext0 = __cpuid(0x8000_0000);
    if ext0.eax >= 0x8000_0001 {
        let e1 = __cpuid(0x8000_0001);
        caps.svm = (e1.ecx & (1 << 2)) != 0;
    }

    // Leaf 7, sub-leaf 0: EBX bit 25 = Intel Processor Trace.
    if max_leaf >= 7 {
        let l7 = __cpuid_count(7, 0);
        caps.intel_pt = (l7.ebx & (1 << 25)) != 0;
    }

    // EPT/NPT presence needs a ring-0 VMX MSR read; imply from VMX/SVM here.
    caps.ept_or_npt = caps.vmx || caps.svm;
    caps.detail = "EPT/NPT presence implied by VMX/SVM (authoritative probe is ring 0)".into();
}

#[cfg(windows)]
fn detect_windows(caps: &mut HostCaps) {
    use std::path::Path;
    // Windows Sandbox ships WindowsSandbox.exe in System32 when the optional
    // feature is enabled.
    let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    caps.windows_sandbox = Path::new(&sysroot).join("System32\\WindowsSandbox.exe").exists();
    // Sandbox-ie / Sandboxie-Plus default install location.
    caps.sandboxie = Path::new("C:\\Program Files\\Sandboxie-Plus\\SbieSvc.exe").exists()
        || Path::new("C:\\Program Files\\Sandboxie\\SbieSvc.exe").exists();
    // Hyper-V hypervisor loaded → vmcompute service present.
    caps.hyperv_present = Path::new(&sysroot).join("System32\\vmcompute.exe").exists();
}
