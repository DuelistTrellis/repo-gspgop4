//! AMD PSP (Platform Security Processor) detection.
//!
//! Checks for AMD SEV/SEV-ES/SEV-SNP capability, fTPM status,
//! and PSP firmware version via CPUID and `/dev/sev`.

use crate::FirmwareReport;

/// Probe AMD PSP status.
pub fn probe_psp(report: &mut FirmwareReport) {
    if !is_amd_cpu() {
        return;
    }

    probe_sev(report);
    probe_psp_version(report);
}

fn is_amd_cpu() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        let cpuid_0 = core::arch::x86_64::__cpuid(0);
        let vendor = [
            cpuid_0.ebx.to_le_bytes(),
            cpuid_0.edx.to_le_bytes(),
            cpuid_0.ecx.to_le_bytes(),
        ];
        let vendor_bytes: Vec<u8> = vendor.iter().flat_map(|b| b.iter().copied()).collect();
        vendor_bytes == b"AuthenticAMD"
    }

    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

fn probe_sev(report: &mut FirmwareReport) {
    #[cfg(target_arch = "x86_64")]
    {
        // CPUID leaf 0x8000001F: AMD SEV capability
        let max_ext = core::arch::x86_64::__cpuid(0x8000_0000);
        if max_ext.eax < 0x8000001F {
            report.sev_capable = Some(false);
            return;
        }

        let sev_cpuid = core::arch::x86_64::__cpuid(0x8000_001F);
        // EAX bit 0: SEV supported
        // EAX bit 1: SEV-ES supported
        // EAX bit 4: SEV-SNP supported
        report.sev_capable = Some(sev_cpuid.eax & 1 != 0);
        report.sev_es_capable = Some(sev_cpuid.eax & (1 << 1) != 0);
        report.sev_snp_capable = Some(sev_cpuid.eax & (1 << 4) != 0);
    }

    // Also try /dev/sev on Linux
    #[cfg(target_os = "linux")]
    {
        use std::path::Path;
        if Path::new("/dev/sev").exists() {
            // Device exists — SEV is available at platform level
            if report.sev_capable.is_none() {
                report.sev_capable = Some(true);
            }
        }
    }
}

#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
fn probe_psp_version(report: &mut FirmwareReport) {
    #[cfg(target_os = "linux")]
    {
        use std::fs;

        // PSP version from sysfs
        let sysfs_paths = [
            "/sys/bus/pci/drivers/ccp/*/psp_security",
            "/sys/class/misc/sev/fw_version",
        ];

        for pattern in &sysfs_paths {
            // Direct path read (glob would need extra dependency)
            let path = pattern.replace('*', "0000:00:01.0");
            if let Ok(content) = fs::read_to_string(&path) {
                let ver = content.trim().to_string();
                if !ver.is_empty() {
                    report.psp_version = Some(ver);
                    return;
                }
            }
        }

        // Try /dev/sev firmware version via SEV_PLATFORM_STATUS
        if let Ok(content) = fs::read_to_string("/sys/class/misc/sev/fw_version") {
            report.psp_version = Some(content.trim().to_string());
        }
    }

    // Probe fTPM
    #[cfg(target_os = "linux")]
    {
        use std::path::Path;
        // fTPM usually exposed as /dev/tpm0 on AMD
        report.psp_ftpm_enabled = Some(Path::new("/dev/tpm0").exists());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_psp_does_not_panic() {
        let mut report = FirmwareReport::new();
        probe_psp(&mut report);
        // On Intel or dev boxes, PSP fields stay None
    }

    #[test]
    fn is_amd_cpu_runs() {
        // Just verify it doesn't panic
        let _ = is_amd_cpu();
    }
}
