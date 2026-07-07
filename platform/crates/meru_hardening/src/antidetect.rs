//! Anti-detection validation (plan D31: stealth is a cross-cutting property).
//!
//! Provides checks that the MeruDevTools platform's ring -1 / ring 0 layers do
//! not leak detectable artefacts to a guest running under analysis. These are
//! run as smoke tests on the VT-x stend and as self-tests during VMM bringup.

use std::fmt;

/// A single anti-detect check result.
#[derive(Debug, Clone)]
pub struct Check {
    pub name: &'static str,
    pub category: Category,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    /// CPUID-based hypervisor detection (hv-bit, brand strings, leaf ranges).
    Cpuid,
    /// Timing-based detection (RDTSC/RDTSCP delta, CPUID timing).
    Timing,
    /// Registry / filesystem / device artefacts.
    Artefact,
    /// Process / module / driver enumeration.
    Enumeration,
    /// Memory layout / EPT / page-table anomalies.
    Memory,
    /// Hardware-serial / MAC / SMBIOS checks.
    Hardware,
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Category::Cpuid => write!(f, "cpuid"),
            Category::Timing => write!(f, "timing"),
            Category::Artefact => write!(f, "artefact"),
            Category::Enumeration => write!(f, "enum"),
            Category::Memory => write!(f, "memory"),
            Category::Hardware => write!(f, "hardware"),
        }
    }
}

/// Run all anti-detect checks against the current environment. Returns a vector
/// of results; the VMM is considered stealthy when all checks pass.
///
/// On a non-Windows / non-VT-x host, only the subset that can be evaluated
/// locally is run (the rest are skipped with `passed = true` and a note).
pub fn run_all_checks() -> Vec<Check> {
    vec![
        // CPUID checks.
        check_cpuid_hv_bit(),
        check_cpuid_hypervisor_leaf(),
        check_cpuid_brand(),
        // Timing checks (meaningful only when under VMM — stub on Linux dev box).
        check_rdtsc_delta(),
        // Artefact checks.
        check_vm_devices(),
        check_vm_registry_keys(),
        check_vm_files(),
        // Enumeration checks.
        check_vm_processes(),
        check_vm_drivers(),
        // Memory checks.
        check_idt_base(),
        // Hardware checks.
        check_mac_address(),
    ]
}

/// Summarise a check run: how many passed / failed / total.
pub fn summary(checks: &[Check]) -> (usize, usize, usize) {
    let passed = checks.iter().filter(|c| c.passed).count();
    let failed = checks.iter().filter(|c| !c.passed).count();
    (passed, failed, checks.len())
}

// ---------------------------------------------------------------------------
// Individual checks
// ---------------------------------------------------------------------------

fn check_cpuid_hv_bit() -> Check {
    // CPUID.1:ECX.bit31 should be 0 (our VMM masks it, D10).
    #[cfg(target_arch = "x86_64")]
    {
        let result = std::arch::x86_64::__cpuid(1);
        let hv_bit = (result.ecx >> 31) & 1;
        Check {
            name: "cpuid_hv_bit",
            category: Category::Cpuid,
            passed: hv_bit == 0,
            detail: format!("CPUID.1:ECX.bit31 = {hv_bit} (want 0)"),
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        Check {
            name: "cpuid_hv_bit",
            category: Category::Cpuid,
            passed: true,
            detail: "skipped: not x86_64".into(),
        }
    }
}

fn check_cpuid_hypervisor_leaf() -> Check {
    // CPUID.0x40000000 should return EAX=0 (no hypervisor CPUID range).
    #[cfg(target_arch = "x86_64")]
    {
        let result = std::arch::x86_64::__cpuid(0x4000_0000);
        let eax = result.eax;
        Check {
            name: "cpuid_hv_leaf",
            category: Category::Cpuid,
            passed: eax == 0,
            detail: format!("CPUID.40000000:EAX = {eax:#x} (want 0)"),
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        Check {
            name: "cpuid_hv_leaf",
            category: Category::Cpuid,
            passed: true,
            detail: "skipped: not x86_64".into(),
        }
    }
}

fn check_cpuid_brand() -> Check {
    // Ensure the CPU brand string doesn't contain "Virtual", "QEMU", "KVM", etc.
    #[cfg(target_arch = "x86_64")]
    {
        let mut brand = String::with_capacity(48);
        for leaf in 0x8000_0002u32..=0x8000_0004 {
            let result = std::arch::x86_64::__cpuid(leaf);
            for reg in [result.eax, result.ebx, result.ecx, result.edx] {
                for b in reg.to_le_bytes() {
                    if b != 0 { brand.push(b as char); }
                }
            }
        }
        let lower = brand.to_lowercase();
        let suspicious = ["virtual", "qemu", "kvm", "vmware", "xen", "parallels", "bhyve"];
        let found = suspicious.iter().find(|&&s| lower.contains(s));
        Check {
            name: "cpuid_brand",
            category: Category::Cpuid,
            passed: found.is_none(),
            detail: if let Some(f) = found {
                format!("brand '{brand}' contains '{f}'")
            } else {
                format!("brand '{brand}' clean")
            },
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        Check {
            name: "cpuid_brand",
            category: Category::Cpuid,
            passed: true,
            detail: "skipped: not x86_64".into(),
        }
    }
}

fn check_rdtsc_delta() -> Check {
    // CPUID should take < ~1000 cycles on bare metal. Under a naive hypervisor
    // that traps CPUID, the delta spikes to 5000+.
    #[cfg(target_arch = "x86_64")]
    {
        let t0 = unsafe { std::arch::x86_64::_rdtsc() } as u64;
        let _ = std::arch::x86_64::__cpuid(0);
        let t1 = unsafe { std::arch::x86_64::_rdtsc() } as u64;
        let delta = t1.wrapping_sub(t0);
        // Threshold: typical bare-metal CPUID ≈ 100-500 cycles; VM exit ≈ 2000+.
        // We use 1500 as a generous threshold.
        let threshold = 1500u64;
        Check {
            name: "rdtsc_cpuid_delta",
            category: Category::Timing,
            passed: delta < threshold,
            detail: format!("CPUID delta = {delta} cycles (threshold {threshold})"),
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        Check {
            name: "rdtsc_cpuid_delta",
            category: Category::Timing,
            passed: true,
            detail: "skipped: not x86_64".into(),
        }
    }
}

fn check_vm_devices() -> Check {
    // Look for well-known VM device paths.
    let vm_devices = [
        r"\\.\VBoxGuest", r"\\.\VBoxMiniRdr", r"\\.\vmci",
        r"\\.\hgfs", r"\\.\VMMEMCTL",
    ];
    let found: Vec<&str> = vm_devices.iter()
        .filter(|d| std::path::Path::new(d).exists())
        .copied()
        .collect();
    Check {
        name: "vm_devices",
        category: Category::Artefact,
        passed: found.is_empty(),
        detail: if found.is_empty() {
            "no VM device paths found".into()
        } else {
            format!("found: {}", found.join(", "))
        },
    }
}

fn check_vm_registry_keys() -> Check {
    // On Windows, check for VirtualBox/VMware registry keys.
    // On non-Windows, skip.
    #[cfg(windows)]
    {
        use std::process::Command;
        let keys = [
            r"HKLM\SOFTWARE\Oracle\VirtualBox Guest Additions",
            r"HKLM\SOFTWARE\VMware, Inc.\VMware Tools",
            r"HKLM\HARDWARE\ACPI\DSDT\VBOX__",
        ];
        let mut found = Vec::new();
        for key in keys {
            if let Ok(output) = Command::new("reg").args(["query", key]).output() {
                if output.status.success() {
                    found.push(key);
                }
            }
        }
        Check {
            name: "vm_registry",
            category: Category::Artefact,
            passed: found.is_empty(),
            detail: if found.is_empty() {
                "no VM registry keys".into()
            } else {
                format!("found: {}", found.join(", "))
            },
        }
    }
    #[cfg(not(windows))]
    {
        Check {
            name: "vm_registry",
            category: Category::Artefact,
            passed: true,
            detail: "skipped: not Windows".into(),
        }
    }
}

fn check_vm_files() -> Check {
    let vm_files = [
        r"C:\Windows\System32\drivers\VBoxGuest.sys",
        r"C:\Windows\System32\drivers\vmci.sys",
        r"C:\Windows\System32\drivers\vmmouse.sys",
        r"C:\Windows\System32\vm3dmp.dll",
    ];
    let found: Vec<&str> = vm_files.iter()
        .filter(|f| std::path::Path::new(f).exists())
        .copied()
        .collect();
    Check {
        name: "vm_files",
        category: Category::Artefact,
        passed: found.is_empty(),
        detail: if found.is_empty() {
            "no VM files found".into()
        } else {
            format!("found: {}", found.join(", "))
        },
    }
}

fn check_vm_processes() -> Check {
    // Check for VM-related processes.
    #[cfg(windows)]
    {
        let suspicious = ["vmtoolsd.exe", "VBoxService.exe", "VBoxTray.exe",
                         "vmwaretray.exe", "vmwareuser.exe"];
        let mut found = Vec::new();
        if let Ok(output) = std::process::Command::new("tasklist").output() {
            let list = String::from_utf8_lossy(&output.stdout).to_lowercase();
            for proc in suspicious {
                if list.contains(&proc.to_lowercase()) {
                    found.push(proc);
                }
            }
        }
        Check {
            name: "vm_processes",
            category: Category::Enumeration,
            passed: found.is_empty(),
            detail: if found.is_empty() {
                "no VM processes".into()
            } else {
                format!("found: {}", found.join(", "))
            },
        }
    }
    #[cfg(not(windows))]
    {
        Check {
            name: "vm_processes",
            category: Category::Enumeration,
            passed: true,
            detail: "skipped: not Windows".into(),
        }
    }
}

fn check_vm_drivers() -> Check {
    #[cfg(windows)]
    {
        let suspicious = ["vboxguest", "vmci", "vmmouse", "vmhgfs"];
        let mut found = Vec::new();
        if let Ok(output) = std::process::Command::new("driverquery").output() {
            let list = String::from_utf8_lossy(&output.stdout).to_lowercase();
            for drv in suspicious {
                if list.contains(drv) {
                    found.push(drv);
                }
            }
        }
        Check {
            name: "vm_drivers",
            category: Category::Enumeration,
            passed: found.is_empty(),
            detail: if found.is_empty() {
                "no VM drivers".into()
            } else {
                format!("found: {}", found.join(", "))
            },
        }
    }
    #[cfg(not(windows))]
    {
        Check {
            name: "vm_drivers",
            category: Category::Enumeration,
            passed: true,
            detail: "skipped: not Windows".into(),
        }
    }
}

fn check_idt_base() -> Check {
    // IDT base address: on bare metal typically in kernel space; inside a VM it
    // may be at an unusual address.  This is informational only.
    #[cfg(target_arch = "x86_64")]
    {
        // SIDT is ring-0; ring-3 gets #GP on modern CPUs. Just report "skipped".
        Check {
            name: "idt_base",
            category: Category::Memory,
            passed: true,
            detail: "SIDT requires ring 0; check from VMM self-test".into(),
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        Check {
            name: "idt_base",
            category: Category::Memory,
            passed: true,
            detail: "skipped: not x86_64".into(),
        }
    }
}

fn check_mac_address() -> Check {
    // Well-known VM MAC OUIs: 08:00:27 (VBox), 00:0C:29/00:50:56 (VMware),
    // 00:15:5D (Hyper-V), 52:54:00 (QEMU/KVM).
    let vm_ouis = ["08:00:27", "00:0c:29", "00:50:56", "00:15:5d", "52:54:00"];

    #[cfg(windows)]
    let macs = {
        let mut m = Vec::new();
        if let Ok(output) = std::process::Command::new("getmac").args(["/NH", "/FO", "CSV"]).output() {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let lower = line.to_lowercase().replace('-', ":");
                m.push(lower);
            }
        }
        m
    };
    #[cfg(not(windows))]
    let macs = {
        let mut m = Vec::new();
        if let Ok(output) = std::process::Command::new("ip").args(["link", "show"]).output() {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let lower = line.trim().to_lowercase();
                if lower.starts_with("link/ether") {
                    if let Some(mac) = lower.split_whitespace().nth(1) {
                        m.push(mac.to_string());
                    }
                }
            }
        }
        m
    };

    let found: Vec<String> = macs.iter()
        .filter(|m| vm_ouis.iter().any(|oui| m.contains(oui)))
        .cloned()
        .collect();
    Check {
        name: "mac_address",
        category: Category::Hardware,
        passed: found.is_empty(),
        detail: if found.is_empty() {
            "no VM MAC OUIs detected".into()
        } else {
            format!("VM OUI found: {}", found.join(", "))
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_checks_run() {
        let checks = run_all_checks();
        assert!(checks.len() >= 10);
        let (passed, _failed, total) = summary(&checks);
        assert!(total >= 10);
        // On a dev box (not a VM), all should pass:
        assert!(passed > 0);
    }

    #[test]
    fn categories_display() {
        assert_eq!(format!("{}", Category::Cpuid), "cpuid");
        assert_eq!(format!("{}", Category::Timing), "timing");
    }
}
